import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

import { InvalidRequestError, LangfuseNotFoundError } from "@langfuse/shared";
import type { PrismaClient } from "@langfuse/shared/src/db";
import { decrypt, encrypt } from "@langfuse/shared/encryption";
import {
  createSecureLlmFetch,
  LLMValidationError,
  logger,
  redis as defaultRedis,
  validateLlmConnectionBaseURL,
} from "@langfuse/shared/src/server";
import { z } from "zod/v4";

import { GATEWAY_MCP_PROTOCOL_VERSION } from "@/src/features/ai-gateway/constants/gatewayMcpPresentation";
import {
  GATEWAY_MCP_OAUTH_CALLBACK_PATH,
  GATEWAY_MCP_OAUTH_CLIENT_METADATA_PATH,
} from "@/src/features/ai-gateway/constants/gatewayMcpServers";
import { GATEWAY_MCP_DETAIL_TABS } from "@/src/features/ai-gateway/constants/gatewayMcpTabs";
import { buildGatewayMcpServerPath } from "@/src/features/ai-gateway/fns/gatewayUrls/buildGatewayMcpServerPath";
import {
  requireGatewayMcpAdmin,
  requireGatewayMcpInvoke,
} from "@/src/features/ai-gateway/server/gatewayAccess";
import {
  invalidateGatewayMcpServerCache,
  invalidateGatewayMcpUserCredentialCache,
} from "@/src/features/ai-gateway/server/resolve/gatewayResolveCache";
import {
  type GatewayMcpOAuthTokenAuthMethod,
  type GatewayMcpPublicOAuthConfig,
  type GatewayMcpStoredOAuthConfig,
} from "@/src/features/ai-gateway/types/gatewayMcpServer";
import { auditLog } from "@/src/features/audit-logs/auditLog";
import type { OrgAuthedContext } from "@/src/server/api/trpc";
import { getProductBaseUrl } from "@/src/utils/base-url";
import {
  GatewayMcpServerRepository,
  type GatewayMcpServerWithCredentialsRecord,
  type RemovedOAuthCredentialsSnapshot,
} from "./gatewayMcpServerRepository";
import { invalidateGatewayMcpToolsCache } from "./gatewayMcpToolCatalogService";

const OAUTH_STATE_KEY_PREFIX = "ai-gateway:mcp-oauth:state";
const OAUTH_STATE_TTL_SECONDS = 10 * 60;
const OAUTH_REFRESH_LOCK_PREFIX = "ai-gateway:mcp-oauth:refresh-lock";
const OAUTH_REFRESH_LOCK_TTL_SECONDS = 10;
const OAUTH_REFRESH_BACKOFF_PREFIX = "ai-gateway:mcp-oauth:refresh-backoff";
const OAUTH_REFRESH_BACKOFF_TTL_SECONDS = 15;
const OAUTH_REGISTER_LOCK_PREFIX = "ai-gateway:mcp-oauth:register-lock";
const OAUTH_REGISTER_LOCK_TTL_SECONDS = 10;
const OAUTH_REGISTER_WAIT_MS = 150;
const OAUTH_REGISTER_MAX_WAIT_ATTEMPTS = 20;
const OAUTH_RESOLVE_WAIT_MS = 150;
const OAUTH_RESOLVE_MAX_WAIT_ATTEMPTS = 24;
const OAUTH_CATALOG_WAIT_MS = 300;
const OAUTH_CATALOG_MAX_WAIT_ATTEMPTS = 34;
const OAUTH_PROACTIVE_REFRESH_BUFFER_MS = 60_000;
const DISCOVERY_TIMEOUT_MS = 10_000;
const TOKEN_EXCHANGE_TIMEOUT_MS = 10_000;
const RESOLVE_REFRESH_TIMEOUT_MS = 3_500;
const REVOCATION_TIMEOUT_MS = 5_000;
const REVOCATION_CONCURRENCY = 10;
const MAX_METADATA_BYTES = 256 * 1024;
const OAUTH_CLIENT_NAME = "Langfuse AI Gateway";
const LOCALHOST_HOST_PATTERN = /^(localhost|127\.0\.0\.1|\[::1\])$/i;

export const GATEWAY_MCP_OAUTH_COOKIE_NAME = "lf_gw_mcp_oauth";

const CONSUME_STATE_LUA = `
local val = redis.call("GET", KEYS[1])
if val then
  redis.call("DEL", KEYS[1])
end
return val
`;

const RELEASE_LOCK_LUA = `
if redis.call("GET", KEYS[1]) == ARGV[1] then
  return redis.call("DEL", KEYS[1])
end
return 0
`;

const PERMANENT_REFRESH_ERRORS = new Set([
  "invalid_grant",
  "unauthorized_client",
  "invalid_client",
]);

const GatewayMcpOAuthTokenPayloadSchema = z.object({
  v: z.literal(1),
  kind: z.literal("oauth_token"),
  accessToken: z.string().min(1),
  refreshToken: z.string().min(1).nullable().optional(),
  tokenType: z.string().min(1).default("Bearer"),
  expiresAt: z.number().int().positive().nullable().optional(),
  scope: z.string().min(1).nullable().optional(),
  issuer: z.string().min(1),
  resource: z.string().min(1).nullable().optional(),
});

export type GatewayMcpOAuthTokenPayload = z.infer<
  typeof GatewayMcpOAuthTokenPayloadSchema
>;

const GatewayMcpOAuthServerSecretPayloadSchema = z.object({
  v: z.literal(1),
  kind: z.literal("oauth_server"),
  clientSecret: z.string().min(1).nullable().optional(),
  token: GatewayMcpOAuthTokenPayloadSchema.nullable().optional(),
});

export type GatewayMcpOAuthServerSecretPayload = z.infer<
  typeof GatewayMcpOAuthServerSecretPayloadSchema
>;

const PendingOAuthStateSchema = z.object({
  organizationId: z.string().min(1),
  serverId: z.string().min(1),
  serverName: z.string().min(1),
  serverUrlOrigin: z.string().min(1),
  userId: z.string().min(1),
  authType: z.enum(["OAUTH_SHARED", "OAUTH_USER"]),
  codeVerifier: z.string().min(1),
  browserNonce: z.string().min(1),
  expectedIssuer: z.string().min(1),
  issSupported: z.boolean(),
  tokenEndpoint: z.string().min(1),
  revocationEndpoint: z.string().min(1).nullable(),
  clientId: z.string().min(1),
  tokenEndpointAuthMethod: z.enum([
    "none",
    "client_secret_basic",
    "client_secret_post",
  ]),
  redirectUri: z.string().min(1),
  resource: z.string().min(1),
});

type PendingOAuthState = z.infer<typeof PendingOAuthStateSchema>;

const ProtectedResourceMetadataSchema = z.object({
  resource: z.string().min(1).optional(),
  authorization_servers: z.array(z.string().min(1)).min(1),
  scopes_supported: z.array(z.string().min(1)).optional(),
});

const AuthorizationServerMetadataSchema = z.object({
  issuer: z.string().min(1),
  authorization_endpoint: z.string().min(1),
  token_endpoint: z.string().min(1),
  registration_endpoint: z.string().min(1).optional(),
  revocation_endpoint: z.string().min(1).optional(),
  code_challenge_methods_supported: z.array(z.string().min(1)).optional(),
  authorization_response_iss_parameter_supported: z.boolean().optional(),
  client_id_metadata_document_supported: z.boolean().optional(),
  scopes_supported: z.array(z.string().min(1)).optional(),
  token_endpoint_auth_methods_supported: z.array(z.string().min(1)).optional(),
});

const DcrResponseSchema = z.object({
  client_id: z.string().min(1),
  client_secret: z.string().min(1).optional(),
  token_endpoint_auth_method: z.string().min(1).optional(),
});

const TokenResponseSchema = z.object({
  access_token: z.string().min(1),
  token_type: z.string().min(1).optional(),
  expires_in: z.coerce.number().positive().optional(),
  refresh_token: z.string().min(1).optional(),
  scope: z.string().optional(),
});

const OAuthErrorBodySchema = z.object({
  error: z.string().min(1).optional(),
  error_description: z.string().optional(),
});

type DiscoveredOAuthMetadata = {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  registrationEndpoint: string | null;
  revocationEndpoint: string | null;
  resource: string;
  authorizationResponseIssParameterSupported: boolean;
  clientIdMetadataDocumentSupported: boolean;
  asScopesSupported: string[];
  prmScopesSupported: string[];
  challengeScope: string | null;
  tokenEndpointAuthMethodsSupported: string[];
};

export type ResolvedOAuthAccessToken =
  | { status: "ready"; accessToken: string }
  | { status: "missing" };

export class GatewayMcpOAuthService {
  private readonly repo: GatewayMcpServerRepository;

  constructor(prisma: PrismaClient) {
    this.repo = new GatewayMcpServerRepository(prisma);
  }

  static getCallbackUrl(): string {
    const baseUrl = getProductBaseUrl();
    const basePath = baseUrl.pathname.replace(/\/$/, "");
    return `${baseUrl.origin}${basePath}${GATEWAY_MCP_OAUTH_CALLBACK_PATH}`;
  }

  static getClientMetadataDocumentUrl(): string {
    const baseUrl = getProductBaseUrl();
    const basePath = baseUrl.pathname.replace(/\/$/, "");
    return `${baseUrl.origin}${basePath}${GATEWAY_MCP_OAUTH_CLIENT_METADATA_PATH}`;
  }

  static buildClientMetadataDocument() {
    const baseUrl = getProductBaseUrl();
    const clientUri = `${baseUrl.origin}${baseUrl.pathname.replace(/\/$/, "")}`;
    return {
      client_id: GatewayMcpOAuthService.getClientMetadataDocumentUrl(),
      client_name: OAUTH_CLIENT_NAME,
      client_uri: clientUri,
      redirect_uris: [GatewayMcpOAuthService.getCallbackUrl()],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    };
  }

  static toPublicOAuthConfig(
    stored: GatewayMcpStoredOAuthConfig | null,
  ): GatewayMcpPublicOAuthConfig | null {
    if (!stored) return null;
    return {
      registrationMode: stored.registrationMode,
      clientId: stored.registrationMode === "static" ? stored.clientId : null,
      hasClientSecret: stored.hasClientSecret,
      scopes: stored.scopes,
      connectedAt: stored.connectedAt,
      tokenExpiresAt: stored.tokenExpiresAt,
      grantedScopes: stored.grantedScopes,
    };
  }

  static encryptServerSecretPayload(
    payload: GatewayMcpOAuthServerSecretPayload,
  ): string | null {
    if (!payload.clientSecret && !payload.token) {
      return null;
    }
    return encrypt(JSON.stringify(payload));
  }

  static decryptServerSecretPayload(
    encryptedCredential: string | null,
  ): GatewayMcpOAuthServerSecretPayload | null {
    if (!encryptedCredential) return null;
    try {
      const raw = decrypt(encryptedCredential);
      const parsed = GatewayMcpOAuthServerSecretPayloadSchema.safeParse(
        JSON.parse(raw),
      );
      return parsed.success ? parsed.data : null;
    } catch {
      return null;
    }
  }

  static encryptUserTokenPayload(payload: GatewayMcpOAuthTokenPayload): string {
    return encrypt(JSON.stringify(payload));
  }

  static decryptUserTokenPayload(
    encryptedCredential: string | null,
  ): GatewayMcpOAuthTokenPayload | null {
    if (!encryptedCredential) return null;
    try {
      const raw = decrypt(encryptedCredential);
      const parsed = GatewayMcpOAuthTokenPayloadSchema.safeParse(
        JSON.parse(raw),
      );
      return parsed.success ? parsed.data : null;
    } catch {
      return null;
    }
  }

  /**
   * Discovers Protected Resource Metadata (RFC 9728) and Authorization Server
   * Metadata (RFC 8414 / OIDC Discovery 1.0) in the exact priority order
   * mandated by MCP 2026-07-28, enforcing exact issuer matching, PRM resource
   * binding (RFC 9728 §3.3), and PKCE S256.
   */
  async discoverAuthorizationServer(
    serverUrl: string,
  ): Promise<DiscoveredOAuthMetadata> {
    const fetchFn = createOAuthFetch();
    const challenge = await probeMcpServerChallenge(fetchFn, serverUrl);
    const prm = await discoverProtectedResourceMetadata(
      fetchFn,
      serverUrl,
      challenge.resourceMetadataUrl,
    );
    const canonicalResource = deriveAndValidateCanonicalResourceUri(
      serverUrl,
      prm.resource,
    );
    const expectedIssuer = prm.authorization_servers[0]!;
    const asMetadata = await discoverAsMetadata(fetchFn, expectedIssuer);

    if (asMetadata.issuer !== expectedIssuer) {
      throw new InvalidRequestError(
        "Authorization server metadata issuer does not match the advertised authorization server.",
      );
    }

    if (
      !asMetadata.code_challenge_methods_supported ||
      !asMetadata.code_challenge_methods_supported.includes("S256")
    ) {
      throw new InvalidRequestError(
        "Authorization server does not advertise PKCE S256 support as required by MCP 2026-07-28.",
      );
    }

    await validateOAuthEndpointUrl(
      asMetadata.authorization_endpoint,
      "authorization endpoint",
    );
    await validateOAuthEndpointUrl(asMetadata.token_endpoint, "token endpoint");
    if (asMetadata.registration_endpoint) {
      await validateOAuthEndpointUrl(
        asMetadata.registration_endpoint,
        "registration endpoint",
      );
    }
    if (asMetadata.revocation_endpoint) {
      await validateOAuthEndpointUrl(
        asMetadata.revocation_endpoint,
        "revocation endpoint",
      );
    }

    return {
      issuer: asMetadata.issuer,
      authorizationEndpoint: asMetadata.authorization_endpoint,
      tokenEndpoint: asMetadata.token_endpoint,
      registrationEndpoint: asMetadata.registration_endpoint ?? null,
      revocationEndpoint: asMetadata.revocation_endpoint ?? null,
      resource: canonicalResource,
      authorizationResponseIssParameterSupported:
        asMetadata.authorization_response_iss_parameter_supported === true,
      clientIdMetadataDocumentSupported:
        asMetadata.client_id_metadata_document_supported === true,
      asScopesSupported: asMetadata.scopes_supported ?? [],
      prmScopesSupported: prm.scopes_supported ?? [],
      challengeScope: challenge.scope,
      tokenEndpointAuthMethodsSupported:
        asMetadata.token_endpoint_auth_methods_supported ?? [],
    };
  }

  async startAuthorization(params: {
    organizationId: string;
    serverId: string;
    session: OrgAuthedContext["session"];
  }): Promise<{ authorizationUrl: string; browserNonce: string }> {
    const server = await this.repo.findByIdWithCredentials({
      organizationId: params.organizationId,
      id: params.serverId,
    });
    if (!server) {
      throw new LangfuseNotFoundError("MCP server not found");
    }
    if (
      server.authType !== "OAUTH_SHARED" &&
      server.authType !== "OAUTH_USER"
    ) {
      throw new InvalidRequestError("This MCP server does not use OAuth.");
    }

    if (server.authType === "OAUTH_SHARED") {
      requireGatewayMcpAdmin({
        session: params.session,
        orgId: params.organizationId,
      });
    } else {
      requireGatewayMcpInvoke({
        session: params.session,
        orgId: params.organizationId,
      });
    }

    if (!defaultRedis) {
      throw new InvalidRequestError(
        "Redis is required to initiate OAuth authorization flows.",
      );
    }

    const discovery = await this.discoverAuthorizationServer(server.url);
    const callbackUrl = GatewayMcpOAuthService.getCallbackUrl();
    const registration = await this.resolveClientRegistrationSingleFlight({
      organizationId: params.organizationId,
      serverId: server.id,
      expectedAuthType: server.authType,
      expectedUrlOrigin: new URL(server.url).origin,
      discovery,
      callbackUrl,
    });

    const state = randomBase64Url(32);
    const codeVerifier = randomBase64Url(32);
    const codeChallenge = sha256Base64Url(codeVerifier);
    const browserNonce = randomBase64Url(32);

    const scope = selectAuthorizationScope({
      configuredScopes: registration.configuredScopes,
      challengeScope: discovery.challengeScope,
      prmScopesSupported: discovery.prmScopesSupported,
      asScopesSupported: discovery.asScopesSupported,
    });

    const pendingState: PendingOAuthState = {
      organizationId: params.organizationId,
      serverId: server.id,
      serverName: server.name,
      serverUrlOrigin: new URL(server.url).origin,
      userId: params.session.user.id,
      authType: server.authType,
      codeVerifier,
      browserNonce,
      expectedIssuer: discovery.issuer,
      issSupported: discovery.authorizationResponseIssParameterSupported,
      tokenEndpoint: discovery.tokenEndpoint,
      revocationEndpoint: discovery.revocationEndpoint,
      clientId: registration.clientId,
      tokenEndpointAuthMethod: registration.tokenEndpointAuthMethod,
      redirectUri: callbackUrl,
      resource: discovery.resource,
    };

    await defaultRedis.set(
      oauthStateCacheKey(state),
      JSON.stringify(pendingState),
      "EX",
      OAUTH_STATE_TTL_SECONDS,
    );

    const authUrl = new URL(discovery.authorizationEndpoint);
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("client_id", registration.clientId);
    authUrl.searchParams.set("redirect_uri", callbackUrl);
    authUrl.searchParams.set("code_challenge", codeChallenge);
    authUrl.searchParams.set("code_challenge_method", "S256");
    authUrl.searchParams.set("state", state);
    authUrl.searchParams.set("resource", discovery.resource);
    if (scope) {
      authUrl.searchParams.set("scope", scope);
    }

    return {
      authorizationUrl: authUrl.toString(),
      browserNonce,
    };
  }

  async completeCallback(params: {
    stateParam: string | null;
    codeParam: string | null;
    errorParam: string | null;
    issParam: string | null;
    browserNonce: string | null;
    session: OrgAuthedContext["session"];
  }): Promise<{ redirectPath: string }> {
    if (!params.stateParam || !params.browserNonce) {
      throw new InvalidRequestError("Missing OAuth state or browser binding.");
    }
    if (!defaultRedis) {
      throw new InvalidRequestError(
        "Redis is required to complete OAuth authorization flows.",
      );
    }

    const rawState = await defaultRedis.eval(
      CONSUME_STATE_LUA,
      1,
      oauthStateCacheKey(params.stateParam),
    );
    if (typeof rawState !== "string") {
      throw new InvalidRequestError(
        "OAuth authorization state is invalid or expired. Try connecting again.",
      );
    }

    const parsedState = PendingOAuthStateSchema.safeParse(JSON.parse(rawState));
    if (!parsedState.success) {
      throw new InvalidRequestError("Invalid OAuth authorization state.");
    }
    const pending = parsedState.data;

    if (!safeStringEqual(params.browserNonce, pending.browserNonce)) {
      throw new InvalidRequestError(
        "OAuth callback did not match the initiating browser session.",
      );
    }
    if (params.session.user.id !== pending.userId) {
      throw new InvalidRequestError(
        "OAuth callback must be completed by the user who started the flow.",
      );
    }

    if (pending.authType === "OAUTH_SHARED") {
      requireGatewayMcpAdmin({
        session: params.session,
        orgId: pending.organizationId,
      });
    } else {
      requireGatewayMcpInvoke({
        session: params.session,
        orgId: pending.organizationId,
      });
    }

    const targetTab =
      pending.authType === "OAUTH_SHARED"
        ? GATEWAY_MCP_DETAIL_TABS.settings
        : GATEWAY_MCP_DETAIL_TABS.connect;
    const baseRedirectPath = buildGatewayMcpServerPath(
      pending.organizationId,
      pending.serverId,
      { tab: targetTab },
    );

    // RFC 9207 / MCP 2026-07-28: validate `iss` strictly BEFORE inspecting
    // error parameters or exchanging the authorization code.
    if (pending.issSupported && !params.issParam) {
      return {
        redirectPath: appendQueryParams(baseRedirectPath, {
          oauth_status: "error",
          oauth_error: "issuer_mismatch",
        }),
      };
    }
    if (
      params.issParam !== null &&
      params.issParam !== pending.expectedIssuer
    ) {
      return {
        redirectPath: appendQueryParams(baseRedirectPath, {
          oauth_status: "error",
          oauth_error: "issuer_mismatch",
        }),
      };
    }

    if (params.errorParam) {
      return {
        redirectPath: appendQueryParams(baseRedirectPath, {
          oauth_status: "error",
          oauth_error: sanitizeOAuthErrorCode(params.errorParam),
        }),
      };
    }

    if (!params.codeParam) {
      return {
        redirectPath: appendQueryParams(baseRedirectPath, {
          oauth_status: "error",
          oauth_error: "missing_code",
        }),
      };
    }

    const server = await this.repo.findByIdWithCredentials({
      organizationId: pending.organizationId,
      id: pending.serverId,
    });
    if (
      !server ||
      server.authType !== pending.authType ||
      new URL(server.url).origin !== pending.serverUrlOrigin ||
      server.oauthConfig?.clientId !== pending.clientId ||
      server.oauthConfig?.issuer !== pending.expectedIssuer
    ) {
      return {
        redirectPath: appendQueryParams(baseRedirectPath, {
          oauth_status: "error",
          oauth_error: "server_changed",
        }),
      };
    }

    const serverSecrets = GatewayMcpOAuthService.decryptServerSecretPayload(
      server.encryptedCredential,
    );
    let tokenPayload: GatewayMcpOAuthTokenPayload;
    try {
      tokenPayload = await exchangeAuthorizationCode({
        tokenEndpoint: pending.tokenEndpoint,
        code: params.codeParam,
        redirectUri: pending.redirectUri,
        codeVerifier: pending.codeVerifier,
        resource: pending.resource,
        clientId: pending.clientId,
        clientSecret: serverSecrets?.clientSecret ?? null,
        tokenEndpointAuthMethod: pending.tokenEndpointAuthMethod,
        issuer: pending.expectedIssuer,
      });
    } catch (error) {
      logger.warn("MCP OAuth token exchange failed", {
        organizationId: pending.organizationId,
        serverId: server.id,
        errorName: error instanceof Error ? error.name : "UnknownError",
      });
      return {
        redirectPath: appendQueryParams(baseRedirectPath, {
          oauth_status: "error",
          oauth_error: "token_exchange_failed",
        }),
      };
    }

    const orgSession: OrgAuthedContext["session"] = {
      ...params.session,
      orgId: pending.organizationId,
    };

    if (pending.authType === "OAUTH_SHARED") {
      const nextServerSecret =
        GatewayMcpOAuthService.encryptServerSecretPayload({
          v: 1,
          kind: "oauth_server",
          clientSecret: serverSecrets?.clientSecret ?? null,
          token: tokenPayload,
        });
      const saved = await this.repo.updateSharedOAuthTokenIfServerMatches({
        organizationId: pending.organizationId,
        serverId: server.id,
        expectedServer: {
          urlOrigin: pending.serverUrlOrigin,
          clientId: pending.clientId,
          issuer: pending.expectedIssuer,
        },
        nextEncryptedCredential: nextServerSecret,
        oauthConfigPatch: {
          connectedAt: new Date().toISOString(),
          tokenExpiresAt: tokenPayload.expiresAt
            ? new Date(tokenPayload.expiresAt).toISOString()
            : null,
          grantedScopes: tokenPayload.scope ?? null,
        },
      });
      if (!saved) {
        return {
          redirectPath: appendQueryParams(baseRedirectPath, {
            oauth_status: "error",
            oauth_error: "server_changed",
          }),
        };
      }
      await Promise.all([
        invalidateGatewayMcpServerCache(pending.organizationId, [server.name]),
        invalidateGatewayMcpToolsCache(pending.organizationId, server.id),
        clearRefreshBackoff(pending.organizationId, server.id),
      ]);
      await auditLog({
        session: orgSession,
        orgId: pending.organizationId,
        resourceType: "gatewayMcpServer",
        resourceId: server.id,
        action: "oauthConnect",
        after: {
          serverId: server.id,
          serverName: server.name,
          issuer: pending.expectedIssuer,
          hasExpiresAt: Boolean(tokenPayload.expiresAt),
        },
      });
    } else {
      const encryptedUserToken =
        GatewayMcpOAuthService.encryptUserTokenPayload(tokenPayload);
      const saved = await this.repo.upsertUserOAuthCredentialIfServerMatches({
        organizationId: pending.organizationId,
        serverId: server.id,
        userId: pending.userId,
        encryptedCredential: encryptedUserToken,
        expiresAt: tokenPayload.expiresAt
          ? new Date(tokenPayload.expiresAt)
          : null,
        expectedServer: {
          urlOrigin: pending.serverUrlOrigin,
          clientId: pending.clientId,
          issuer: pending.expectedIssuer,
        },
      });
      if (!saved) {
        return {
          redirectPath: appendQueryParams(baseRedirectPath, {
            oauth_status: "error",
            oauth_error: "server_changed",
          }),
        };
      }
      await Promise.all([
        invalidateGatewayMcpUserCredentialCache(
          pending.organizationId,
          server.name,
          [pending.userId],
        ),
        invalidateGatewayMcpToolsCache(pending.organizationId, server.id, {
          userId: pending.userId,
        }),
        clearRefreshBackoff(pending.organizationId, server.id, pending.userId),
      ]);
      await auditLog({
        session: orgSession,
        orgId: pending.organizationId,
        resourceType: "gatewayMcpUserCredential",
        resourceId: saved.id,
        action: "oauthConnect",
        after: {
          serverId: server.id,
          serverName: server.name,
          userId: pending.userId,
          issuer: pending.expectedIssuer,
        },
      });
    }

    return {
      redirectPath: appendQueryParams(baseRedirectPath, {
        oauth_status: "connected",
      }),
    };
  }

  /**
   * Resolves a valid OAuth access token for either `OAUTH_SHARED` or
   * `OAUTH_USER`. Refreshes expired (or soon-to-expire) tokens under a
   * distributed Redis singleflight lock, enforcing strict issuer binding and
   * short transient-failure backoff.
   */
  async resolveAccessToken(params: {
    organizationId: string;
    server: {
      id: string;
      name: string;
      url: string;
      authType: "OAUTH_SHARED" | "OAUTH_USER";
      oauthConfig: GatewayMcpStoredOAuthConfig | null;
      encryptedCredential: string | null;
    };
    userId?: string;
    userEncryptedCredential?: string | null;
    isResolvePath: boolean;
  }): Promise<ResolvedOAuthAccessToken> {
    const serverSecrets = GatewayMcpOAuthService.decryptServerSecretPayload(
      params.server.encryptedCredential,
    );
    const currentToken =
      params.server.authType === "OAUTH_SHARED"
        ? (serverSecrets?.token ?? null)
        : GatewayMcpOAuthService.decryptUserTokenPayload(
            params.userEncryptedCredential ?? null,
          );

    if (!currentToken) {
      return { status: "missing" };
    }

    const oauthConfig = params.server.oauthConfig;
    // Never use or refresh a token minted by a different authorization server.
    if (oauthConfig?.issuer && currentToken.issuer !== oauthConfig.issuer) {
      return { status: "missing" };
    }

    const now = Date.now();
    const needsRefresh =
      typeof currentToken.expiresAt === "number" &&
      currentToken.expiresAt <= now + OAUTH_PROACTIVE_REFRESH_BUFFER_MS;

    if (!needsRefresh) {
      return { status: "ready", accessToken: currentToken.accessToken };
    }

    if (
      !currentToken.refreshToken ||
      !oauthConfig?.tokenEndpoint ||
      !oauthConfig.clientId ||
      !oauthConfig.issuer
    ) {
      return isUnexpired(currentToken)
        ? { status: "ready", accessToken: currentToken.accessToken }
        : { status: "missing" };
    }

    const backoffUserId =
      params.server.authType === "OAUTH_USER" ? params.userId : undefined;
    if (
      await hasRefreshBackoff(
        params.organizationId,
        params.server.id,
        backoffUserId,
      )
    ) {
      return isUnexpired(currentToken)
        ? { status: "ready", accessToken: currentToken.accessToken }
        : { status: "missing" };
    }

    return this.refreshWithLock({
      organizationId: params.organizationId,
      server: params.server,
      userId: params.userId,
      currentToken,
      isResolvePath: params.isResolvePath,
    });
  }

  async disconnectSharedOAuth(params: {
    organizationId: string;
    serverId: string;
    session: OrgAuthedContext["session"];
  }): Promise<{ serverId: string; hasSharedCredential: false }> {
    const server = await this.repo.findByIdWithCredentials({
      organizationId: params.organizationId,
      id: params.serverId,
    });
    if (!server) {
      throw new LangfuseNotFoundError("MCP server not found");
    }
    if (server.authType !== "OAUTH_SHARED") {
      throw new InvalidRequestError(
        "This MCP server does not use shared OAuth.",
      );
    }

    // Preserve client credentials & discovered metadata so admins can reconnect
    // without re-entering their OAuth client configuration. Lock the row FOR UPDATE
    // so concurrent secret rotations or token refreshes are not overwritten.
    const { removedOAuth } = await this.repo.update({
      organizationId: params.organizationId,
      id: server.id,
      oauthConfigPatch: {
        connectedAt: null,
        tokenExpiresAt: null,
        grantedScopes: null,
      },
      transformEncryptedCredential: (currentEncryptedCredential) => {
        const currentSecrets =
          GatewayMcpOAuthService.decryptServerSecretPayload(
            currentEncryptedCredential,
          );
        return GatewayMcpOAuthService.encryptServerSecretPayload({
          v: 1,
          kind: "oauth_server",
          clientSecret: currentSecrets?.clientSecret ?? null,
          token: null,
        });
      },
      captureRemovedOAuth: true,
    });

    await Promise.all([
      invalidateGatewayMcpServerCache(params.organizationId, [server.name]),
      invalidateGatewayMcpToolsCache(params.organizationId, server.id),
      clearRefreshBackoff(params.organizationId, server.id),
    ]);
    await auditLog({
      session: params.session,
      orgId: params.organizationId,
      resourceType: "gatewayMcpServer",
      resourceId: server.id,
      action: "oauthDisconnect",
      before: {
        serverId: server.id,
        serverName: server.name,
        hasSharedCredential: server.hasSharedCredential,
      },
    });

    this.scheduleRemovedOAuthRevocation({
      removedOAuth,
      revokeSharedToken: true,
      revokeUserTokens: false,
    });

    return { serverId: server.id, hasSharedCredential: false };
  }

  /**
   * Schedules best-effort RFC 7009 token revocation after a DB write commits so
   * failed saves never revoke live tokens and slow revocation endpoints never
   * block the admin or user request path.
   */
  scheduleRemovedOAuthRevocation(params: {
    removedOAuth: RemovedOAuthCredentialsSnapshot | null;
    revokeSharedToken: boolean;
    revokeUserTokens: boolean;
  }): void {
    const { removedOAuth, revokeSharedToken, revokeUserTokens } = params;
    if (!removedOAuth?.oauthConfig) return;

    const tasks: Array<Promise<void>> = [];
    if (revokeSharedToken && removedOAuth.authType === "OAUTH_SHARED") {
      const secrets = GatewayMcpOAuthService.decryptServerSecretPayload(
        removedOAuth.encryptedCredential,
      );
      if (secrets?.token) {
        tasks.push(
          this.revokeTokenBestEffort({
            oauthConfig: removedOAuth.oauthConfig,
            clientSecret: secrets.clientSecret ?? null,
            token: secrets.token,
          }),
        );
      }
    }

    if (
      revokeUserTokens &&
      removedOAuth.authType === "OAUTH_USER" &&
      removedOAuth.userEncryptedCredentials.length > 0
    ) {
      tasks.push(
        this.revokeEncryptedUserTokensBestEffort({
          server: {
            authType: "OAUTH_USER",
            oauthConfig: removedOAuth.oauthConfig,
            encryptedCredential: removedOAuth.encryptedCredential,
          },
          encryptedCredentials: removedOAuth.userEncryptedCredentials,
        }),
      );
    }

    if (tasks.length === 0) return;

    Promise.allSettled(tasks).catch((error) => {
      logger.warn(
        "Unexpected error during background MCP OAuth token revocation",
        {
          error: error instanceof Error ? error.message : String(error),
        },
      );
    });
  }

  /** Best-effort RFC 7009 revocation for a batch of encrypted per-user OAuth tokens. */
  private async revokeEncryptedUserTokensBestEffort(params: {
    server: Pick<
      GatewayMcpServerWithCredentialsRecord,
      "authType" | "oauthConfig" | "encryptedCredential"
    >;
    encryptedCredentials: readonly string[];
  }): Promise<void> {
    if (
      params.server.authType !== "OAUTH_USER" ||
      !params.server.oauthConfig ||
      params.encryptedCredentials.length === 0
    ) {
      return;
    }

    const oauthConfig = params.server.oauthConfig;
    const serverSecrets = GatewayMcpOAuthService.decryptServerSecretPayload(
      params.server.encryptedCredential,
    );
    const clientSecret = serverSecrets?.clientSecret ?? null;

    for (
      let i = 0;
      i < params.encryptedCredentials.length;
      i += REVOCATION_CONCURRENCY
    ) {
      const batch = params.encryptedCredentials.slice(
        i,
        i + REVOCATION_CONCURRENCY,
      );
      await Promise.all(
        batch.map(async (encrypted) => {
          const token =
            GatewayMcpOAuthService.decryptUserTokenPayload(encrypted);
          if (!token) return;
          if (oauthConfig.issuer && token.issuer !== oauthConfig.issuer) return;
          await this.revokeTokenBestEffort({
            oauthConfig,
            clientSecret,
            token,
          });
        }),
      );
    }
  }

  /** Best-effort RFC 7009 token revocation; never throws or blocks local cleanup. */
  private async revokeTokenBestEffort(params: {
    oauthConfig: GatewayMcpStoredOAuthConfig;
    clientSecret: string | null;
    token: GatewayMcpOAuthTokenPayload;
  }): Promise<void> {
    const revocationEndpoint = params.oauthConfig.revocationEndpoint;
    const clientId = params.oauthConfig.clientId;
    if (!revocationEndpoint || !clientId) return;

    const tokenToRevoke = params.token.refreshToken ?? params.token.accessToken;
    const tokenTypeHint = params.token.refreshToken
      ? "refresh_token"
      : "access_token";

    try {
      const fetchFn = createOAuthFetch();
      const body = new URLSearchParams({
        token: tokenToRevoke,
        token_type_hint: tokenTypeHint,
      });
      const headers = buildTokenEndpointHeaders({
        clientId,
        clientSecret: params.clientSecret,
        authMethod: params.oauthConfig.tokenEndpointAuthMethod ?? "none",
        body,
      });
      const response = await fetchFn(revocationEndpoint, {
        method: "POST",
        headers,
        body: body.toString(),
        signal: AbortSignal.timeout(REVOCATION_TIMEOUT_MS),
      });
      await response.body?.cancel().catch(() => {});
    } catch {
      // RFC 7009 revocation is best-effort; local credential deletion always wins.
    }
  }

  private async resolveClientRegistrationSingleFlight(params: {
    organizationId: string;
    serverId: string;
    expectedAuthType: "OAUTH_SHARED" | "OAUTH_USER";
    expectedUrlOrigin: string;
    discovery: DiscoveredOAuthMetadata;
    callbackUrl: string;
  }): Promise<{
    clientId: string;
    tokenEndpointAuthMethod: GatewayMcpOAuthTokenAuthMethod;
    configuredScopes: string | null;
  }> {
    const lockKey = oauthRegisterLockKey(
      params.organizationId,
      params.serverId,
    );
    const lockToken = randomBase64Url(16);
    let acquired = true;

    if (defaultRedis) {
      for (
        let attempt = 0;
        attempt < OAUTH_REGISTER_MAX_WAIT_ATTEMPTS;
        attempt++
      ) {
        try {
          const result = await defaultRedis.set(
            lockKey,
            lockToken,
            "EX",
            OAUTH_REGISTER_LOCK_TTL_SECONDS,
            "NX",
          );
          if (result === "OK") {
            acquired = true;
            break;
          }
          acquired = false;
        } catch {
          acquired = true;
          break;
        }
        await sleep(OAUTH_REGISTER_WAIT_MS);
        const fresh = await this.repo.findByIdWithCredentials({
          organizationId: params.organizationId,
          id: params.serverId,
        });
        if (
          fresh?.oauthConfig?.clientId &&
          fresh.oauthConfig.issuer === params.discovery.issuer &&
          fresh.oauthConfig.tokenEndpointAuthMethod &&
          fresh.authType === params.expectedAuthType &&
          new URL(fresh.url).origin === params.expectedUrlOrigin
        ) {
          return {
            clientId: fresh.oauthConfig.clientId,
            tokenEndpointAuthMethod: fresh.oauthConfig.tokenEndpointAuthMethod,
            configuredScopes: fresh.oauthConfig.scopes,
          };
        }
      }
    }

    try {
      const freshServer = await this.repo.findByIdWithCredentials({
        organizationId: params.organizationId,
        id: params.serverId,
      });
      if (
        !freshServer ||
        freshServer.authType !== params.expectedAuthType ||
        new URL(freshServer.url).origin !== params.expectedUrlOrigin
      ) {
        throw new InvalidRequestError(
          "MCP server configuration changed while starting OAuth. Try again.",
        );
      }

      return await this.resolveClientRegistration({
        organizationId: params.organizationId,
        server: freshServer,
        expectedAuthType: params.expectedAuthType,
        expectedUrlOrigin: params.expectedUrlOrigin,
        discovery: params.discovery,
        callbackUrl: params.callbackUrl,
      });
    } finally {
      if (acquired && defaultRedis) {
        await defaultRedis
          .eval(RELEASE_LOCK_LUA, 1, lockKey, lockToken)
          .catch(() => {});
      }
    }
  }

  private async resolveClientRegistration(params: {
    organizationId: string;
    server: GatewayMcpServerWithCredentialsRecord;
    expectedAuthType: "OAUTH_SHARED" | "OAUTH_USER";
    expectedUrlOrigin: string;
    discovery: DiscoveredOAuthMetadata;
    callbackUrl: string;
  }): Promise<{
    clientId: string;
    tokenEndpointAuthMethod: GatewayMcpOAuthTokenAuthMethod;
    configuredScopes: string | null;
  }> {
    const existingConfig =
      params.server.oauthConfig ?? defaultStoredOAuthConfig("automatic");
    const serverSecrets = GatewayMcpOAuthService.decryptServerSecretPayload(
      params.server.encryptedCredential,
    );
    const isIssuerChanged =
      Boolean(existingConfig.issuer) &&
      existingConfig.issuer !== params.discovery.issuer;

    if (existingConfig.registrationMode === "static") {
      if (!existingConfig.clientId) {
        throw new InvalidRequestError(
          "Configure a pre-registered OAuth Client ID in Settings before connecting.",
        );
      }
      if (isIssuerChanged) {
        throw new InvalidRequestError(
          `MCP server now advertises authorization server "${params.discovery.issuer}", which does not match the issuer "${existingConfig.issuer}" bound to the pre-registered client. Update the client credentials in Settings to rebind.`,
        );
      }

      const authMethod = negotiateStaticAuthMethod(
        Boolean(serverSecrets?.clientSecret),
        params.discovery.tokenEndpointAuthMethodsSupported,
      );
      const result = await this.repo.updateServerOAuthRegistrationIfMatches({
        organizationId: params.organizationId,
        serverId: params.server.id,
        expectedAuthType: params.expectedAuthType,
        expectedUrlOrigin: params.expectedUrlOrigin,
        expectedRegistrationMode: "static",
        oauthConfigPatch: {
          tokenEndpointAuthMethod: authMethod,
          resolvedRegistrationType: "static",
          issuer: params.discovery.issuer,
          authorizationEndpoint: params.discovery.authorizationEndpoint,
          tokenEndpoint: params.discovery.tokenEndpoint,
          revocationEndpoint: params.discovery.revocationEndpoint,
          resource: params.discovery.resource,
          authorizationResponseIssParameterSupported:
            params.discovery.authorizationResponseIssParameterSupported,
        },
      });
      if (!result.updated) {
        throw new InvalidRequestError(
          "MCP server configuration changed while starting OAuth. Try again.",
        );
      }
      return {
        clientId: existingConfig.clientId,
        tokenEndpointAuthMethod: authMethod,
        configuredScopes: existingConfig.scopes,
      };
    }

    // Automatic mode priority per MCP 2026-07-28 Client Registration:
    // 1. Keep an existing working DCR registration bound to the exact same AS issuer
    //    so existing member/shared refresh tokens are not silently invalidated if the
    //    AS later starts advertising CIMD (SEP-2352).
    if (
      existingConfig.resolvedRegistrationType === "dcr" &&
      !isIssuerChanged &&
      existingConfig.issuer === params.discovery.issuer &&
      existingConfig.clientId
    ) {
      const authMethod =
        existingConfig.tokenEndpointAuthMethod ??
        negotiateStaticAuthMethod(
          Boolean(serverSecrets?.clientSecret),
          params.discovery.tokenEndpointAuthMethodsSupported,
        );
      const result = await this.repo.updateServerOAuthRegistrationIfMatches({
        organizationId: params.organizationId,
        serverId: params.server.id,
        expectedAuthType: params.expectedAuthType,
        expectedUrlOrigin: params.expectedUrlOrigin,
        expectedRegistrationMode: "automatic",
        oauthConfigPatch: {
          authorizationEndpoint: params.discovery.authorizationEndpoint,
          tokenEndpoint: params.discovery.tokenEndpoint,
          revocationEndpoint: params.discovery.revocationEndpoint,
          resource: params.discovery.resource,
          authorizationResponseIssParameterSupported:
            params.discovery.authorizationResponseIssParameterSupported,
        },
      });
      if (!result.updated) {
        throw new InvalidRequestError(
          "MCP server configuration changed while starting OAuth. Try again.",
        );
      }
      return {
        clientId: existingConfig.clientId,
        tokenEndpointAuthMethod: authMethod,
        configuredScopes: existingConfig.scopes,
      };
    }

    // 2. CIMD when AS supports it and Langfuse has a public HTTPS metadata URL.
    const cimdUrl = GatewayMcpOAuthService.getClientMetadataDocumentUrl();
    if (
      params.discovery.clientIdMetadataDocumentSupported &&
      isPublicHttpsUrl(cimdUrl)
    ) {
      const isClientBindingChanged =
        isIssuerChanged ||
        (Boolean(existingConfig.clientId) &&
          existingConfig.clientId !== cimdUrl);
      const result = await this.repo.updateServerOAuthRegistrationIfMatches({
        organizationId: params.organizationId,
        serverId: params.server.id,
        expectedAuthType: params.expectedAuthType,
        expectedUrlOrigin: params.expectedUrlOrigin,
        expectedRegistrationMode: "automatic",
        clearUserCredentials:
          isClientBindingChanged && params.expectedAuthType === "OAUTH_USER",
        ...(isClientBindingChanged ? { nextEncryptedCredential: null } : {}),
        oauthConfigPatch: {
          clientId: cimdUrl,
          hasClientSecret: false,
          tokenEndpointAuthMethod: "none",
          resolvedRegistrationType: "cimd",
          issuer: params.discovery.issuer,
          authorizationEndpoint: params.discovery.authorizationEndpoint,
          tokenEndpoint: params.discovery.tokenEndpoint,
          revocationEndpoint: params.discovery.revocationEndpoint,
          resource: params.discovery.resource,
          authorizationResponseIssParameterSupported:
            params.discovery.authorizationResponseIssParameterSupported,
          ...(isClientBindingChanged
            ? { connectedAt: null, tokenExpiresAt: null, grantedScopes: null }
            : {}),
        },
      });
      if (!result.updated) {
        throw new InvalidRequestError(
          "MCP server configuration changed while starting OAuth. Try again.",
        );
      }
      if (isClientBindingChanged) {
        await invalidateGatewayMcpServerCache(params.organizationId, [
          params.server.name,
        ]);
        this.scheduleRemovedOAuthRevocation({
          removedOAuth: result.removedOAuth,
          revokeSharedToken: params.expectedAuthType === "OAUTH_SHARED",
          revokeUserTokens: params.expectedAuthType === "OAUTH_USER",
        });
      }
      return {
        clientId: cimdUrl,
        tokenEndpointAuthMethod: "none",
        configuredScopes: existingConfig.scopes,
      };
    }

    // 3. Fallback to RFC 7591 Dynamic Client Registration.
    if (!params.discovery.registrationEndpoint) {
      throw new InvalidRequestError(
        "This MCP server's authorization server does not support Client ID Metadata Documents or Dynamic Client Registration. Switch to Pre-registered client in Settings and enter a Client ID.",
      );
    }

    const dcrResult = await registerDynamicClient({
      registrationEndpoint: params.discovery.registrationEndpoint,
      callbackUrl: params.callbackUrl,
      supportedAuthMethods: params.discovery.tokenEndpointAuthMethodsSupported,
    });

    const isClientBindingChanged =
      isIssuerChanged ||
      (Boolean(existingConfig.clientId) &&
        existingConfig.clientId !== dcrResult.clientId);

    const nextServerSecrets = GatewayMcpOAuthService.encryptServerSecretPayload(
      {
        v: 1,
        kind: "oauth_server",
        clientSecret: dcrResult.clientSecret,
        token: null,
      },
    );

    const result = await this.repo.updateServerOAuthRegistrationIfMatches({
      organizationId: params.organizationId,
      serverId: params.server.id,
      expectedAuthType: params.expectedAuthType,
      expectedUrlOrigin: params.expectedUrlOrigin,
      expectedRegistrationMode: "automatic",
      clearUserCredentials:
        isClientBindingChanged && params.expectedAuthType === "OAUTH_USER",
      nextEncryptedCredential: nextServerSecrets,
      oauthConfigPatch: {
        clientId: dcrResult.clientId,
        hasClientSecret: Boolean(dcrResult.clientSecret),
        tokenEndpointAuthMethod: dcrResult.tokenEndpointAuthMethod,
        resolvedRegistrationType: "dcr",
        issuer: params.discovery.issuer,
        authorizationEndpoint: params.discovery.authorizationEndpoint,
        tokenEndpoint: params.discovery.tokenEndpoint,
        revocationEndpoint: params.discovery.revocationEndpoint,
        resource: params.discovery.resource,
        authorizationResponseIssParameterSupported:
          params.discovery.authorizationResponseIssParameterSupported,
        ...(isClientBindingChanged
          ? { connectedAt: null, tokenExpiresAt: null, grantedScopes: null }
          : {}),
      },
    });
    if (!result.updated) {
      throw new InvalidRequestError(
        "MCP server configuration changed while starting OAuth. Try again.",
      );
    }
    if (isClientBindingChanged) {
      await invalidateGatewayMcpServerCache(params.organizationId, [
        params.server.name,
      ]);
      this.scheduleRemovedOAuthRevocation({
        removedOAuth: result.removedOAuth,
        revokeSharedToken: params.expectedAuthType === "OAUTH_SHARED",
        revokeUserTokens: params.expectedAuthType === "OAUTH_USER",
      });
    }

    return {
      clientId: dcrResult.clientId,
      tokenEndpointAuthMethod: dcrResult.tokenEndpointAuthMethod,
      configuredScopes: existingConfig.scopes,
    };
  }

  private async refreshWithLock(params: {
    organizationId: string;
    server: {
      id: string;
      name: string;
      url: string;
      authType: "OAUTH_SHARED" | "OAUTH_USER";
    };
    userId?: string;
    currentToken: GatewayMcpOAuthTokenPayload;
    isResolvePath: boolean;
  }): Promise<ResolvedOAuthAccessToken> {
    const scopedUserId =
      params.server.authType === "OAUTH_USER" ? params.userId : undefined;
    const lockKey = oauthRefreshLockKey(
      params.organizationId,
      params.server.id,
      scopedUserId,
    );
    const lockToken = randomBase64Url(16);
    let acquired = true;

    if (defaultRedis) {
      try {
        const result = await defaultRedis.set(
          lockKey,
          lockToken,
          "EX",
          OAUTH_REFRESH_LOCK_TTL_SECONDS,
          "NX",
        );
        acquired = result === "OK";
      } catch {
        acquired = true;
      }
    }

    if (!acquired) {
      const maxAttempts = params.isResolvePath
        ? OAUTH_RESOLVE_MAX_WAIT_ATTEMPTS
        : OAUTH_CATALOG_MAX_WAIT_ATTEMPTS;
      const waitMs = params.isResolvePath
        ? OAUTH_RESOLVE_WAIT_MS
        : OAUTH_CATALOG_WAIT_MS;

      for (let attempt = 0; attempt < maxAttempts; attempt++) {
        await sleep(waitMs);
        if (
          await hasRefreshBackoff(
            params.organizationId,
            params.server.id,
            scopedUserId,
          )
        ) {
          break;
        }
        const reloaded = await this.reloadFreshState({
          organizationId: params.organizationId,
          serverId: params.server.id,
          authType: params.server.authType,
          userId: params.userId,
        });
        if (!reloaded || !reloaded.token) {
          return { status: "missing" };
        }
        if (reloaded.token.accessToken !== params.currentToken.accessToken) {
          return { status: "ready", accessToken: reloaded.token.accessToken };
        }
      }
      return isUnexpired(params.currentToken)
        ? { status: "ready", accessToken: params.currentToken.accessToken }
        : { status: "missing" };
    }

    try {
      const latest = await this.reloadFreshState({
        organizationId: params.organizationId,
        serverId: params.server.id,
        authType: params.server.authType,
        userId: params.userId,
      });
      if (!latest || !latest.token || !latest.oauthConfig) {
        return { status: "missing" };
      }

      if (
        !latest.oauthConfig.issuer ||
        latest.token.issuer !== latest.oauthConfig.issuer ||
        !latest.oauthConfig.tokenEndpoint ||
        !latest.oauthConfig.clientId
      ) {
        return { status: "missing" };
      }

      if (
        typeof latest.token.expiresAt !== "number" ||
        latest.token.expiresAt > Date.now() + OAUTH_PROACTIVE_REFRESH_BUFFER_MS
      ) {
        return { status: "ready", accessToken: latest.token.accessToken };
      }
      if (!latest.token.refreshToken) {
        return isUnexpired(latest.token)
          ? { status: "ready", accessToken: latest.token.accessToken }
          : { status: "missing" };
      }

      const timeoutMs = params.isResolvePath
        ? RESOLVE_REFRESH_TIMEOUT_MS
        : TOKEN_EXCHANGE_TIMEOUT_MS;
      const refreshResult = await executeRefreshGrant({
        tokenEndpoint: latest.oauthConfig.tokenEndpoint,
        refreshToken: latest.token.refreshToken,
        resource:
          latest.token.resource ??
          latest.oauthConfig.resource ??
          normalizeCanonicalUri(new URL(latest.serverUrl)),
        clientId: latest.oauthConfig.clientId,
        clientSecret: latest.clientSecret,
        tokenEndpointAuthMethod:
          latest.oauthConfig.tokenEndpointAuthMethod ?? "none",
        issuer: latest.oauthConfig.issuer,
        timeoutMs,
      });

      if (refreshResult.ok) {
        const refreshedToken: GatewayMcpOAuthTokenPayload = {
          ...refreshResult.token,
          refreshToken:
            refreshResult.token.refreshToken ?? latest.token.refreshToken,
        };
        const persisted = await this.persistRefreshedToken({
          organizationId: params.organizationId,
          server: {
            id: params.server.id,
            name: latest.serverName,
            urlOrigin: new URL(latest.serverUrl).origin,
            authType: params.server.authType,
          },
          oauthConfig: latest.oauthConfig,
          clientSecret: latest.clientSecret,
          previousEncryptedCredential: latest.rawEncryptedCredential,
          userId: params.userId,
          token: refreshedToken,
        });
        if (!persisted) {
          return { status: "missing" };
        }
        return { status: "ready", accessToken: refreshedToken.accessToken };
      }

      if (refreshResult.permanent) {
        logger.warn("Upstream MCP OAuth refresh permanently rejected", {
          organizationId: params.organizationId,
          serverId: params.server.id,
          errorCode: refreshResult.errorCode,
        });
        await this.clearDeadToken({
          organizationId: params.organizationId,
          server: {
            id: params.server.id,
            name: latest.serverName,
            urlOrigin: new URL(latest.serverUrl).origin,
            authType: params.server.authType,
          },
          oauthConfig: latest.oauthConfig,
          clientSecret: latest.clientSecret,
          previousEncryptedCredential: latest.rawEncryptedCredential,
          userId: params.userId,
        });
        return { status: "missing" };
      }

      logger.warn("Upstream MCP OAuth refresh failed transiently", {
        organizationId: params.organizationId,
        serverId: params.server.id,
        status: refreshResult.httpStatus,
      });
      await setRefreshBackoff(
        params.organizationId,
        params.server.id,
        scopedUserId,
      );
      return isUnexpired(latest.token)
        ? { status: "ready", accessToken: latest.token.accessToken }
        : { status: "missing" };
    } finally {
      if (defaultRedis) {
        await defaultRedis
          .eval(RELEASE_LOCK_LUA, 1, lockKey, lockToken)
          .catch(() => {});
      }
    }
  }

  private async reloadFreshState(params: {
    organizationId: string;
    serverId: string;
    authType: "OAUTH_SHARED" | "OAUTH_USER";
    userId?: string;
  }): Promise<{
    serverName: string;
    serverUrl: string;
    oauthConfig: GatewayMcpStoredOAuthConfig | null;
    clientSecret: string | null;
    token: GatewayMcpOAuthTokenPayload | null;
    rawEncryptedCredential: string | null;
  } | null> {
    const server = await this.repo.findByIdWithCredentials({
      organizationId: params.organizationId,
      id: params.serverId,
    });
    if (!server || server.authType !== params.authType) {
      return null;
    }

    const serverSecrets = GatewayMcpOAuthService.decryptServerSecretPayload(
      server.encryptedCredential,
    );

    if (params.authType === "OAUTH_SHARED") {
      return {
        serverName: server.name,
        serverUrl: server.url,
        oauthConfig: server.oauthConfig,
        clientSecret: serverSecrets?.clientSecret ?? null,
        token: serverSecrets?.token ?? null,
        rawEncryptedCredential: server.encryptedCredential,
      };
    }

    if (!params.userId) return null;
    const encryptedUser = await this.repo.findUserEncryptedCredential({
      organizationId: params.organizationId,
      serverId: params.serverId,
      userId: params.userId,
    });
    return {
      serverName: server.name,
      serverUrl: server.url,
      oauthConfig: server.oauthConfig,
      clientSecret: serverSecrets?.clientSecret ?? null,
      token: GatewayMcpOAuthService.decryptUserTokenPayload(encryptedUser),
      rawEncryptedCredential: encryptedUser,
    };
  }

  private async persistRefreshedToken(params: {
    organizationId: string;
    server: {
      id: string;
      name: string;
      urlOrigin: string;
      authType: "OAUTH_SHARED" | "OAUTH_USER";
    };
    oauthConfig: GatewayMcpStoredOAuthConfig;
    clientSecret: string | null;
    previousEncryptedCredential: string | null;
    userId?: string;
    token: GatewayMcpOAuthTokenPayload;
  }): Promise<boolean> {
    if (!params.oauthConfig.clientId || !params.oauthConfig.issuer) {
      return false;
    }

    if (params.server.authType === "OAUTH_SHARED") {
      const encrypted = GatewayMcpOAuthService.encryptServerSecretPayload({
        v: 1,
        kind: "oauth_server",
        clientSecret: params.clientSecret,
        token: params.token,
      });
      const updated = await this.repo.updateSharedOAuthTokenIfServerMatches({
        organizationId: params.organizationId,
        serverId: params.server.id,
        expectedServer: {
          urlOrigin: params.server.urlOrigin,
          clientId: params.oauthConfig.clientId,
          issuer: params.oauthConfig.issuer,
          previousEncryptedCredential: params.previousEncryptedCredential,
        },
        nextEncryptedCredential: encrypted,
        oauthConfigPatch: {
          tokenExpiresAt: params.token.expiresAt
            ? new Date(params.token.expiresAt).toISOString()
            : null,
          grantedScopes: params.token.scope ?? params.oauthConfig.grantedScopes,
        },
      });
      if (updated) {
        await invalidateGatewayMcpServerCache(params.organizationId, [
          params.server.name,
        ]);
      }
      return updated;
    }

    if (!params.userId || !params.previousEncryptedCredential) return false;
    const updated = await this.repo.updateUserOAuthCredentialIfUnchanged({
      organizationId: params.organizationId,
      serverId: params.server.id,
      userId: params.userId,
      previousEncryptedCredential: params.previousEncryptedCredential,
      nextEncryptedCredential: GatewayMcpOAuthService.encryptUserTokenPayload(
        params.token,
      ),
      expiresAt: params.token.expiresAt
        ? new Date(params.token.expiresAt)
        : null,
      expectedServer: {
        urlOrigin: params.server.urlOrigin,
        issuer: params.oauthConfig.issuer,
      },
    });
    if (updated) {
      await invalidateGatewayMcpUserCredentialCache(
        params.organizationId,
        params.server.name,
        [params.userId],
      );
    }
    return updated;
  }

  private async clearDeadToken(params: {
    organizationId: string;
    server: {
      id: string;
      name: string;
      urlOrigin: string;
      authType: "OAUTH_SHARED" | "OAUTH_USER";
    };
    oauthConfig: GatewayMcpStoredOAuthConfig;
    clientSecret: string | null;
    previousEncryptedCredential: string | null;
    userId?: string;
  }): Promise<void> {
    if (!params.oauthConfig.clientId || !params.oauthConfig.issuer) return;

    if (params.server.authType === "OAUTH_SHARED") {
      const encrypted = GatewayMcpOAuthService.encryptServerSecretPayload({
        v: 1,
        kind: "oauth_server",
        clientSecret: params.clientSecret,
        token: null,
      });
      const cleared = await this.repo.updateSharedOAuthTokenIfServerMatches({
        organizationId: params.organizationId,
        serverId: params.server.id,
        expectedServer: {
          urlOrigin: params.server.urlOrigin,
          clientId: params.oauthConfig.clientId,
          issuer: params.oauthConfig.issuer,
          previousEncryptedCredential: params.previousEncryptedCredential,
        },
        nextEncryptedCredential: encrypted,
        oauthConfigPatch: {
          connectedAt: null,
          tokenExpiresAt: null,
          grantedScopes: null,
        },
      });
      if (cleared) {
        await Promise.all([
          invalidateGatewayMcpServerCache(params.organizationId, [
            params.server.name,
          ]),
          invalidateGatewayMcpToolsCache(
            params.organizationId,
            params.server.id,
          ),
        ]);
      }
      return;
    }

    if (!params.userId || !params.previousEncryptedCredential) return;
    const deleted = await this.repo.deleteUserOAuthCredentialIfUnchanged({
      organizationId: params.organizationId,
      serverId: params.server.id,
      userId: params.userId,
      previousEncryptedCredential: params.previousEncryptedCredential,
    });
    if (deleted) {
      await Promise.all([
        invalidateGatewayMcpUserCredentialCache(
          params.organizationId,
          params.server.name,
          [params.userId],
        ),
        invalidateGatewayMcpToolsCache(
          params.organizationId,
          params.server.id,
          {
            userId: params.userId,
          },
        ),
      ]);
    }
  }
}

export function defaultStoredOAuthConfig(
  registrationMode: "automatic" | "static",
): GatewayMcpStoredOAuthConfig {
  return {
    registrationMode,
    clientId: null,
    hasClientSecret: false,
    scopes: null,
    tokenEndpointAuthMethod: null,
    resolvedRegistrationType: null,
    issuer: null,
    authorizationEndpoint: null,
    tokenEndpoint: null,
    revocationEndpoint: null,
    resource: null,
    authorizationResponseIssParameterSupported: false,
    connectedAt: null,
    tokenExpiresAt: null,
    grantedScopes: null,
  };
}

function parseWwwAuthenticateBearerChallenge(headerValue: string | null): {
  resourceMetadataUrl: string | null;
  scope: string | null;
} {
  if (!headerValue) return { resourceMetadataUrl: null, scope: null };

  const bearerMatch = /(?:^|,\s*)Bearer(?:\s+|$)/i.exec(headerValue);
  if (!bearerMatch) return { resourceMetadataUrl: null, scope: null };

  const paramsText = headerValue.slice(
    bearerMatch.index + bearerMatch[0].length,
  );
  let resourceMetadataUrl: string | null = null;
  let scope: string | null = null;

  const paramRegex = /([a-zA-Z0-9_-]+)=(?:"((?:[^"\\]|\\.)*)"|([^\s,]+))/g;
  let match: RegExpExecArray | null;
  while ((match = paramRegex.exec(paramsText)) !== null) {
    const key = match[1]?.toLowerCase();
    const rawValue =
      match[2] !== undefined ? match[2].replace(/\\(.)/g, "$1") : match[3];
    if (!rawValue) continue;
    if (key === "resource_metadata" && !resourceMetadataUrl) {
      resourceMetadataUrl = rawValue;
    } else if (key === "scope" && !scope) {
      scope = rawValue;
    }
  }

  return { resourceMetadataUrl, scope };
}

function buildProtectedResourceMetadataUrls(serverUrl: string): string[] {
  const parsed = new URL(serverUrl);
  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  const urls: string[] = [];
  if (cleanPath.length > 0 && cleanPath !== "/") {
    urls.push(
      `${parsed.origin}/.well-known/oauth-protected-resource${cleanPath}`,
    );
  }
  urls.push(`${parsed.origin}/.well-known/oauth-protected-resource`);
  return urls;
}

function buildAuthorizationServerMetadataUrls(issuer: string): string[] {
  const parsed = new URL(issuer);
  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  if (cleanPath.length > 0 && cleanPath !== "/") {
    return [
      `${parsed.origin}/.well-known/oauth-authorization-server${cleanPath}`,
      `${parsed.origin}/.well-known/openid-configuration${cleanPath}`,
      `${parsed.origin}${cleanPath}/.well-known/openid-configuration`,
    ];
  }
  return [
    `${parsed.origin}/.well-known/oauth-authorization-server`,
    `${parsed.origin}/.well-known/openid-configuration`,
  ];
}

function selectAuthorizationScope(params: {
  configuredScopes: string | null;
  challengeScope: string | null;
  prmScopesSupported: readonly string[];
  asScopesSupported: readonly string[];
}): string | null {
  let baseScopes: string[] = [];
  if (params.configuredScopes?.trim()) {
    baseScopes = params.configuredScopes.trim().split(/\s+/);
  } else if (params.challengeScope?.trim()) {
    baseScopes = params.challengeScope.trim().split(/\s+/);
  } else if (params.prmScopesSupported.length > 0) {
    baseScopes = [...params.prmScopesSupported];
  }

  if (
    params.asScopesSupported.includes("offline_access") &&
    !baseScopes.includes("offline_access")
  ) {
    baseScopes.push("offline_access");
  }

  return baseScopes.length > 0 ? baseScopes.join(" ") : null;
}

/**
 * Validates RFC 9728 §3.3 resource binding so a hostile MCP server cannot
 * coerce the gateway into minting an OAuth token for a third-party audience.
 */
function deriveAndValidateCanonicalResourceUri(
  serverUrl: string,
  prmResource: string | undefined,
): string {
  const serverParsed = new URL(serverUrl);
  const canonicalServer = normalizeCanonicalUri(serverParsed);

  if (!prmResource) {
    return canonicalServer;
  }

  let prmParsed: URL;
  try {
    prmParsed = new URL(prmResource);
  } catch {
    throw new InvalidRequestError(
      "Protected Resource Metadata resource is not a valid URL.",
    );
  }
  if (prmParsed.hash || prmParsed.username || prmParsed.password) {
    throw new InvalidRequestError(
      "Protected Resource Metadata resource must not contain credentials or a fragment.",
    );
  }
  if (prmParsed.origin !== serverParsed.origin) {
    throw new InvalidRequestError(
      "Protected Resource Metadata resource origin does not match the configured MCP server URL.",
    );
  }

  const serverPath = serverParsed.pathname.replace(/\/+$/, "") || "/";
  const prmPath = prmParsed.pathname.replace(/\/+$/, "") || "/";
  const pathMatches =
    prmPath === "/" ||
    serverPath === prmPath ||
    serverPath.startsWith(`${prmPath}/`);
  if (!pathMatches) {
    throw new InvalidRequestError(
      "Protected Resource Metadata resource path does not match the configured MCP server URL.",
    );
  }

  return normalizeCanonicalUri(prmParsed);
}

function normalizeCanonicalUri(url: URL): string {
  const normalized = new URL(url.toString());
  normalized.hash = "";
  const raw = normalized.toString();
  if (normalized.pathname === "/" && !normalized.search) {
    return raw.replace(/\/$/, "");
  }
  return raw;
}

function createOAuthFetch(): typeof fetch {
  return createSecureLlmFetch({
    logContext: "GatewayMcpOAuthService",
    additionalSensitiveHeaders: ["authorization"],
  });
}

async function probeMcpServerChallenge(
  fetchFn: typeof fetch,
  serverUrl: string,
): Promise<{ resourceMetadataUrl: string | null; scope: string | null }> {
  try {
    const response = await fetchFn(serverUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-protocol-version": GATEWAY_MCP_PROTOCOL_VERSION,
        "mcp-method": "tools/list",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
        params: {
          _meta: {
            "io.modelcontextprotocol/protocolVersion":
              GATEWAY_MCP_PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientInfo": {
              name: "langfuse-ai-gateway",
              version: "1.0.0",
            },
            "io.modelcontextprotocol/clientCapabilities": {},
          },
        },
      }),
      signal: AbortSignal.timeout(DISCOVERY_TIMEOUT_MS),
    });
    const wwwAuth = response.headers.get("www-authenticate");
    await response.body?.cancel().catch(() => {});
    if (response.status === 401) {
      return parseWwwAuthenticateBearerChallenge(wwwAuth);
    }
    return { resourceMetadataUrl: null, scope: null };
  } catch (error) {
    if (error instanceof LLMValidationError) {
      throw new InvalidRequestError(
        "Configured MCP server URL is blocked or unreachable.",
      );
    }
    return { resourceMetadataUrl: null, scope: null };
  }
}

async function discoverProtectedResourceMetadata(
  fetchFn: typeof fetch,
  serverUrl: string,
  hintUrl: string | null,
): Promise<z.infer<typeof ProtectedResourceMetadataSchema>> {
  const serverOrigin = new URL(serverUrl).origin;
  const candidates: string[] = [];
  if (hintUrl) {
    await validateOAuthEndpointUrl(hintUrl, "protected resource metadata URL");
    if (new URL(hintUrl).origin !== serverOrigin) {
      throw new InvalidRequestError(
        "Protected Resource Metadata URL origin does not match the configured MCP server.",
      );
    }
    candidates.push(hintUrl);
  }
  for (const fallbackUrl of buildProtectedResourceMetadataUrls(serverUrl)) {
    if (!candidates.includes(fallbackUrl)) {
      candidates.push(fallbackUrl);
    }
  }

  for (const url of candidates) {
    const json = await fetchJsonDocument(fetchFn, url, DISCOVERY_TIMEOUT_MS);
    if (!json) continue;
    const parsed = ProtectedResourceMetadataSchema.safeParse(json);
    if (parsed.success) {
      return parsed.data;
    }
  }

  throw new InvalidRequestError(
    "Could not discover OAuth Protected Resource Metadata (RFC 9728) from this MCP server.",
  );
}

async function discoverAsMetadata(
  fetchFn: typeof fetch,
  issuer: string,
): Promise<z.infer<typeof AuthorizationServerMetadataSchema>> {
  await validateOAuthEndpointUrl(issuer, "authorization server issuer");
  const candidates = buildAuthorizationServerMetadataUrls(issuer);

  for (const url of candidates) {
    const json = await fetchJsonDocument(fetchFn, url, DISCOVERY_TIMEOUT_MS);
    if (!json) continue;
    const parsed = AuthorizationServerMetadataSchema.safeParse(json);
    if (parsed.success) {
      return parsed.data;
    }
  }

  throw new InvalidRequestError(
    "Could not discover OAuth Authorization Server Metadata (RFC 8414 / OpenID Connect Discovery) for this MCP server.",
  );
}

async function fetchJsonDocument(
  fetchFn: typeof fetch,
  url: string,
  timeoutMs: number,
): Promise<unknown | null> {
  try {
    const response = await fetchFn(url, {
      method: "GET",
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      return null;
    }
    const text = await readBoundedResponseText(response, MAX_METADATA_BYTES);
    return JSON.parse(text);
  } catch (error) {
    if (error instanceof LLMValidationError) {
      throw new InvalidRequestError(
        "Discovered OAuth metadata URL is blocked or unreachable.",
      );
    }
    return null;
  }
}

async function registerDynamicClient(params: {
  registrationEndpoint: string;
  callbackUrl: string;
  supportedAuthMethods: readonly string[];
}): Promise<{
  clientId: string;
  clientSecret: string | null;
  tokenEndpointAuthMethod: GatewayMcpOAuthTokenAuthMethod;
}> {
  const preferredAuthMethod = negotiateDcrAuthMethod(
    params.supportedAuthMethods,
  );
  const fetchFn = createOAuthFetch();

  let response: Response;
  try {
    response = await fetchFn(params.registrationEndpoint, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify({
        client_name: OAUTH_CLIENT_NAME,
        redirect_uris: [params.callbackUrl],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        application_type: isLoopbackUrl(params.callbackUrl) ? "native" : "web",
        token_endpoint_auth_method: preferredAuthMethod,
      }),
      signal: AbortSignal.timeout(DISCOVERY_TIMEOUT_MS),
    });
  } catch (error) {
    if (error instanceof LLMValidationError) {
      throw new InvalidRequestError(
        "OAuth Dynamic Client Registration endpoint is blocked or unreachable.",
      );
    }
    throw new InvalidRequestError(
      "Could not reach the OAuth Dynamic Client Registration endpoint.",
    );
  }

  if (!response.ok) {
    await response.body?.cancel().catch(() => {});
    throw new InvalidRequestError(
      `OAuth Dynamic Client Registration failed (HTTP ${response.status}).`,
    );
  }

  const rawText = await readBoundedResponseText(response, MAX_METADATA_BYTES);
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawText);
  } catch {
    throw new InvalidRequestError(
      "OAuth Dynamic Client Registration returned invalid JSON.",
    );
  }

  const parsed = DcrResponseSchema.safeParse(parsedJson);
  if (!parsed.success) {
    throw new InvalidRequestError(
      "OAuth Dynamic Client Registration response is missing client_id.",
    );
  }

  const clientSecret = parsed.data.client_secret ?? null;
  const resolvedAuthMethod = resolveRegisteredAuthMethod(
    parsed.data.token_endpoint_auth_method,
    Boolean(clientSecret),
    preferredAuthMethod,
  );

  return {
    clientId: parsed.data.client_id,
    clientSecret,
    tokenEndpointAuthMethod: resolvedAuthMethod,
  };
}

async function exchangeAuthorizationCode(params: {
  tokenEndpoint: string;
  code: string;
  redirectUri: string;
  codeVerifier: string;
  resource: string;
  clientId: string;
  clientSecret: string | null;
  tokenEndpointAuthMethod: GatewayMcpOAuthTokenAuthMethod;
  issuer: string;
}): Promise<GatewayMcpOAuthTokenPayload> {
  const fetchFn = createOAuthFetch();
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code: params.code,
    redirect_uri: params.redirectUri,
    code_verifier: params.codeVerifier,
    resource: params.resource,
  });
  const headers = buildTokenEndpointHeaders({
    clientId: params.clientId,
    clientSecret: params.clientSecret,
    authMethod: params.tokenEndpointAuthMethod,
    body,
  });

  let response: Response;
  try {
    response = await fetchFn(params.tokenEndpoint, {
      method: "POST",
      headers,
      body: body.toString(),
      signal: AbortSignal.timeout(TOKEN_EXCHANGE_TIMEOUT_MS),
    });
  } catch {
    throw new InvalidRequestError(
      "Could not reach the OAuth token endpoint to complete sign-in.",
    );
  }

  const rawText = await readBoundedResponseText(response, MAX_METADATA_BYTES);
  if (!response.ok) {
    const errorCode = parseOAuthErrorCode(rawText);
    throw new InvalidRequestError(
      errorCode
        ? `OAuth token exchange failed (${errorCode}).`
        : `OAuth token exchange failed (HTTP ${response.status}).`,
    );
  }

  return parseTokenResponse(rawText, params.issuer, params.resource);
}

async function executeRefreshGrant(params: {
  tokenEndpoint: string;
  refreshToken: string;
  resource: string;
  clientId: string;
  clientSecret: string | null;
  tokenEndpointAuthMethod: GatewayMcpOAuthTokenAuthMethod;
  issuer: string;
  timeoutMs: number;
}): Promise<
  | { ok: true; token: GatewayMcpOAuthTokenPayload }
  | { ok: false; permanent: boolean; errorCode?: string; httpStatus?: number }
> {
  const fetchFn = createOAuthFetch();
  const body = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: params.refreshToken,
    resource: params.resource,
  });
  const headers = buildTokenEndpointHeaders({
    clientId: params.clientId,
    clientSecret: params.clientSecret,
    authMethod: params.tokenEndpointAuthMethod,
    body,
  });

  let response: Response;
  try {
    response = await fetchFn(params.tokenEndpoint, {
      method: "POST",
      headers,
      body: body.toString(),
      signal: AbortSignal.timeout(params.timeoutMs),
    });
  } catch {
    return { ok: false, permanent: false };
  }

  const rawText = await readBoundedResponseText(
    response,
    MAX_METADATA_BYTES,
  ).catch(() => "");

  if (!response.ok) {
    const errorCode = parseOAuthErrorCode(rawText);
    const permanent =
      (response.status === 400 || response.status === 401) &&
      Boolean(errorCode && PERMANENT_REFRESH_ERRORS.has(errorCode));
    return {
      ok: false,
      permanent,
      errorCode: errorCode ?? undefined,
      httpStatus: response.status,
    };
  }

  try {
    const token = parseTokenResponse(rawText, params.issuer, params.resource);
    return { ok: true, token };
  } catch {
    return { ok: false, permanent: false, httpStatus: response.status };
  }
}

function parseTokenResponse(
  rawText: string,
  issuer: string,
  resource: string,
): GatewayMcpOAuthTokenPayload {
  let json: unknown;
  try {
    json = JSON.parse(rawText);
  } catch {
    throw new InvalidRequestError(
      "OAuth token endpoint returned invalid JSON.",
    );
  }
  const parsed = TokenResponseSchema.safeParse(json);
  if (!parsed.success) {
    throw new InvalidRequestError(
      "OAuth token endpoint response is missing access_token.",
    );
  }

  const expiresAt = parsed.data.expires_in
    ? Date.now() + Math.floor(parsed.data.expires_in * 1000)
    : null;

  return {
    v: 1,
    kind: "oauth_token",
    accessToken: parsed.data.access_token,
    refreshToken: parsed.data.refresh_token ?? null,
    tokenType: parsed.data.token_type ?? "Bearer",
    expiresAt,
    scope: parsed.data.scope?.trim() || null,
    issuer,
    resource,
  };
}

function buildTokenEndpointHeaders(params: {
  clientId: string;
  clientSecret: string | null;
  authMethod: GatewayMcpOAuthTokenAuthMethod;
  body: URLSearchParams;
}): Record<string, string> {
  const headers: Record<string, string> = {
    "content-type": "application/x-www-form-urlencoded",
    accept: "application/json",
  };

  if (params.authMethod === "client_secret_basic" && params.clientSecret) {
    // RFC 6749 §2.3.1: form-encode client_id and client_secret before Base64.
    const encodedId = encodeURIComponent(params.clientId).replace(/%20/g, "+");
    const encodedSecret = encodeURIComponent(params.clientSecret).replace(
      /%20/g,
      "+",
    );
    const basic = Buffer.from(`${encodedId}:${encodedSecret}`, "utf8").toString(
      "base64",
    );
    headers.authorization = `Basic ${basic}`;
    return headers;
  }

  params.body.set("client_id", params.clientId);
  if (params.authMethod === "client_secret_post" && params.clientSecret) {
    params.body.set("client_secret", params.clientSecret);
  }
  return headers;
}

function negotiateStaticAuthMethod(
  hasClientSecret: boolean,
  supported: readonly string[],
): GatewayMcpOAuthTokenAuthMethod {
  if (!hasClientSecret) return "none";
  if (supported.length === 0) return "client_secret_basic";
  if (supported.includes("client_secret_basic")) return "client_secret_basic";
  if (supported.includes("client_secret_post")) return "client_secret_post";
  return "client_secret_basic";
}

function negotiateDcrAuthMethod(
  supported: readonly string[],
): GatewayMcpOAuthTokenAuthMethod {
  if (supported.length === 0 || supported.includes("none")) return "none";
  if (supported.includes("client_secret_post")) return "client_secret_post";
  if (supported.includes("client_secret_basic")) return "client_secret_basic";
  return "none";
}

function resolveRegisteredAuthMethod(
  returned: string | undefined,
  hasSecret: boolean,
  fallback: GatewayMcpOAuthTokenAuthMethod,
): GatewayMcpOAuthTokenAuthMethod {
  if (
    returned === "none" ||
    returned === "client_secret_basic" ||
    returned === "client_secret_post"
  ) {
    return returned;
  }
  if (!hasSecret) return "none";
  return fallback === "none" ? "client_secret_post" : fallback;
}

async function validateOAuthEndpointUrl(
  rawUrl: string,
  label: string,
): Promise<void> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new InvalidRequestError(
      `Discovered OAuth ${label} is not a valid URL.`,
    );
  }
  if (parsed.username || parsed.password || parsed.hash) {
    throw new InvalidRequestError(
      `Discovered OAuth ${label} must not contain credentials or a fragment.`,
    );
  }
  try {
    await validateLlmConnectionBaseURL(rawUrl);
  } catch {
    throw new InvalidRequestError(
      `Discovered OAuth ${label} is blocked or invalid.`,
    );
  }
}

function isPublicHttpsUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return (
      parsed.protocol === "https:" &&
      parsed.pathname.length > 1 &&
      !LOCALHOST_HOST_PATTERN.test(parsed.hostname)
    );
  } catch {
    return false;
  }
}

function isLoopbackUrl(rawUrl: string): boolean {
  try {
    return LOCALHOST_HOST_PATTERN.test(new URL(rawUrl).hostname);
  } catch {
    return false;
  }
}

function oauthStateCacheKey(state: string): string {
  return `${OAUTH_STATE_KEY_PREFIX}:${state}`;
}

function oauthRegisterLockKey(
  organizationId: string,
  serverId: string,
): string {
  return `${OAUTH_REGISTER_LOCK_PREFIX}:${organizationId}:${serverId}`;
}

function oauthRefreshLockKey(
  organizationId: string,
  serverId: string,
  userId?: string,
): string {
  return userId
    ? `${OAUTH_REFRESH_LOCK_PREFIX}:${organizationId}:${serverId}:u:${userId}`
    : `${OAUTH_REFRESH_LOCK_PREFIX}:${organizationId}:${serverId}`;
}

function oauthRefreshBackoffKey(
  organizationId: string,
  serverId: string,
  userId?: string,
): string {
  return userId
    ? `${OAUTH_REFRESH_BACKOFF_PREFIX}:${organizationId}:${serverId}:u:${userId}`
    : `${OAUTH_REFRESH_BACKOFF_PREFIX}:${organizationId}:${serverId}`;
}

async function hasRefreshBackoff(
  organizationId: string,
  serverId: string,
  userId?: string,
): Promise<boolean> {
  if (!defaultRedis) return false;
  try {
    const val = await defaultRedis.get(
      oauthRefreshBackoffKey(organizationId, serverId, userId),
    );
    return val !== null;
  } catch {
    return false;
  }
}

async function setRefreshBackoff(
  organizationId: string,
  serverId: string,
  userId?: string,
): Promise<void> {
  if (!defaultRedis) return;
  try {
    await defaultRedis.set(
      oauthRefreshBackoffKey(organizationId, serverId, userId),
      "1",
      "EX",
      OAUTH_REFRESH_BACKOFF_TTL_SECONDS,
    );
  } catch {
    // Redis backoff is best-effort.
  }
}

async function clearRefreshBackoff(
  organizationId: string,
  serverId: string,
  userId?: string,
): Promise<void> {
  if (!defaultRedis) return;
  try {
    await defaultRedis.del(
      oauthRefreshBackoffKey(organizationId, serverId, userId),
    );
  } catch {
    // Redis backoff cleanup is best-effort.
  }
}

function randomBase64Url(bytes: number): string {
  return randomBytes(bytes).toString("base64url");
}

function sha256Base64Url(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("base64url");
}

function safeStringEqual(left: string, right: string): boolean {
  const leftBuf = Buffer.from(left, "utf8");
  const rightBuf = Buffer.from(right, "utf8");
  if (leftBuf.length !== rightBuf.length) return false;
  return timingSafeEqual(leftBuf, rightBuf);
}

function parseOAuthErrorCode(rawText: string): string | null {
  try {
    const parsed = OAuthErrorBodySchema.safeParse(JSON.parse(rawText));
    return parsed.success && parsed.data.error
      ? sanitizeOAuthErrorCode(parsed.data.error)
      : null;
  } catch {
    return null;
  }
}

function sanitizeOAuthErrorCode(rawCode: string): string {
  const cleaned = rawCode
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, "")
    .slice(0, 64);
  return cleaned || "oauth_failed";
}

function appendQueryParams(
  path: string,
  params: Record<string, string>,
): string {
  const url = new URL(path, "http://langfuse.invalid");
  for (const [key, value] of Object.entries(params)) {
    url.searchParams.set(key, value);
  }
  return `${url.pathname}${url.search}`;
}

function isUnexpired(token: GatewayMcpOAuthTokenPayload): boolean {
  return typeof token.expiresAt !== "number" || token.expiresAt > Date.now();
}

async function readBoundedResponseText(
  response: Response,
  maxBytes: number,
): Promise<string> {
  if (!response.body) {
    const buffer = await response.arrayBuffer();
    if (buffer.byteLength > maxBytes) {
      throw new InvalidRequestError(
        "OAuth endpoint response exceeded size limit.",
      );
    }
    return new TextDecoder().decode(buffer);
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        throw new InvalidRequestError(
          "OAuth endpoint response exceeded size limit.",
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(combined);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
