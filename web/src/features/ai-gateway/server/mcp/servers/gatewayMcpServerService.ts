import {
  InvalidRequestError,
  LangfuseConflictError,
  LangfuseNotFoundError,
} from "@langfuse/shared";
import { MAX_TIME_SERIES_BREAKDOWN_VALUES } from "@langfuse/shared/query";
import { Prisma, type PrismaClient } from "@langfuse/shared/src/db";
import {
  type GatewayGuardrailTimeBucket,
  getGatewayMcpCallsTimeSeriesFromEvents,
  validateLlmConnectionBaseURL,
} from "@langfuse/shared/src/server";

import { env } from "@/src/env.mjs";
import {
  GATEWAY_MCP_SERVER_MAX_PER_ORGANIZATION,
  GATEWAY_MCP_SERVER_NAME_ERRORS,
} from "@/src/features/ai-gateway/constants/gatewayMcpServers";
import { getGatewayBaseUrl } from "@/src/features/ai-gateway/fns/gatewayUrls/getGatewayBaseUrl";
import { getGatewayMcpServerNameError } from "@/src/features/ai-gateway/fns/getGatewayMcpServerNameError";
import { GatewayConfigService } from "@/src/features/ai-gateway/server/config/gatewayConfigService";
import { invalidateGatewayMcpServerCache } from "@/src/features/ai-gateway/server/resolve/gatewayResolveCache";
import {
  GatewayMcpAuthHeaderNameSchema,
  GatewayMcpAuthHeaderPrefixSchema,
  type GatewayMcpAuthType,
  type GatewayMcpCapability,
  GatewayMcpOAuthClientIdSchema,
  GatewayMcpOAuthClientSecretSchema,
  type GatewayMcpOAuthRegistrationMode,
  GatewayMcpOAuthScopesSchema,
  type GatewayMcpServerRow,
  type GatewayMcpStoredOAuthConfig,
} from "@/src/features/ai-gateway/types/gatewayMcpServer";
import { auditLog } from "@/src/features/audit-logs/auditLog";
import type { OrgAuthedContext } from "@/src/server/api/trpc";
import { getProductBaseUrl } from "@/src/utils/base-url";
import { GatewayMcpCredentialService } from "./gatewayMcpCredentialService";
import {
  defaultStoredOAuthConfig,
  GatewayMcpOAuthService,
} from "./gatewayMcpOAuthService";
import {
  type GatewayMcpServerRecord,
  GatewayMcpServerRepository,
  type GatewayMcpServerWithCredentialsRecord,
  type GatewayMcpUserCredentialHint,
} from "./gatewayMcpServerRepository";
import { invalidateGatewayMcpToolsCache } from "./gatewayMcpToolCatalogService";

const DUPLICATE_NAME_MESSAGE = GATEWAY_MCP_SERVER_NAME_ERRORS.duplicate;

type GatewayMcpTimeSeriesSelection =
  | { type: "ids"; ids: string[] }
  | { type: "matching"; searchQuery?: string };

type ResolvedAuthWriteConfig = {
  authType: GatewayMcpAuthType;
  authHeaderName: string | null;
  authHeaderPrefix: string | null;
  oauthConfig: GatewayMcpStoredOAuthConfig | null;
  encryptedCredential: string | null | undefined;
  clearUserCredentials: boolean;
  revokeSharedOAuthToken: boolean;
  authChanged: boolean;
};

export class GatewayMcpServerService {
  private readonly repo: GatewayMcpServerRepository;
  private readonly configService: GatewayConfigService;
  private readonly credentialService: GatewayMcpCredentialService;
  private readonly oauthService: GatewayMcpOAuthService;

  constructor(prisma: PrismaClient) {
    this.repo = new GatewayMcpServerRepository(prisma);
    this.configService = new GatewayConfigService(prisma);
    this.credentialService = new GatewayMcpCredentialService(prisma);
    this.oauthService = new GatewayMcpOAuthService(prisma);
  }

  private getGatewayBaseUrl(): string {
    return getGatewayBaseUrl(
      getProductBaseUrl(),
      env.LANGFUSE_AI_GATEWAY_PUBLIC_URL,
    );
  }

  async list(params: {
    organizationId: string;
    userId?: string;
    searchQuery?: string;
    page: number;
    limit: number;
  }): Promise<{
    servers: GatewayMcpServerRow[];
    totalCount: number;
    organizationCount: number;
    gatewayBaseUrl: string;
    oauthCallbackUrl: string;
  }> {
    const [{ servers, totalCount }, organizationCount] = await Promise.all([
      this.repo.list(params),
      params.searchQuery
        ? this.repo.countByOrganization(params.organizationId)
        : Promise.resolve(null),
    ]);
    const userAuthServerIds = servers
      .filter((server) => isUserScopedAuthType(server.authType))
      .map((server) => server.id);
    const userCredentialHints = params.userId
      ? await this.repo.listUserCredentialHints({
          organizationId: params.organizationId,
          userId: params.userId,
          serverIds: userAuthServerIds,
        })
      : new Map<string, GatewayMcpUserCredentialHint>();

    return {
      servers: servers.map((server) =>
        toRow(server, userCredentialHints.get(server.id)),
      ),
      totalCount,
      organizationCount: organizationCount ?? totalCount,
      gatewayBaseUrl: this.getGatewayBaseUrl(),
      oauthCallbackUrl: GatewayMcpOAuthService.getCallbackUrl(),
    };
  }

  async getById(params: {
    organizationId: string;
    id: string;
    userId?: string;
  }): Promise<{
    server: GatewayMcpServerRow;
    gatewayBaseUrl: string;
    oauthCallbackUrl: string;
  }> {
    const existing = await this.repo.findById({
      organizationId: params.organizationId,
      id: params.id,
    });
    if (!existing) {
      throw new LangfuseNotFoundError("MCP server not found");
    }
    const userCredentialHints =
      isUserScopedAuthType(existing.authType) && params.userId
        ? await this.repo.listUserCredentialHints({
            organizationId: params.organizationId,
            userId: params.userId,
            serverIds: [existing.id],
          })
        : new Map<string, GatewayMcpUserCredentialHint>();
    return {
      server: toRow(existing, userCredentialHints.get(existing.id)),
      gatewayBaseUrl: this.getGatewayBaseUrl(),
      oauthCallbackUrl: GatewayMcpOAuthService.getCallbackUrl(),
    };
  }

  async listMatching(params: {
    organizationId: string;
    searchQuery?: string;
  }): Promise<{ id: string; name: string }[]> {
    return this.repo.listMatching(params);
  }

  async getCallsTimeSeries(params: {
    organizationId: string;
    fromTimestamp: Date;
    toTimestamp: Date;
    granularity: GatewayGuardrailTimeBucket;
    selection?: GatewayMcpTimeSeriesSelection;
  }) {
    const recordingProjectId = await this.configService.getRecordingProjectId(
      params.organizationId,
    );
    if (!recordingProjectId) {
      throw new InvalidRequestError("Gateway requests are not recorded");
    }

    const serverIds = await this.resolveTimeSeriesServerIds(
      params.organizationId,
      params.selection,
    );
    const groupByServer =
      serverIds !== undefined &&
      serverIds.length > 0 &&
      serverIds.length <= MAX_TIME_SERIES_BREAKDOWN_VALUES;

    const points = await getGatewayMcpCallsTimeSeriesFromEvents({
      projectId: recordingProjectId,
      fromTimestamp: params.fromTimestamp,
      toTimestamp: params.toTimestamp,
      granularity: params.granularity,
      serverIds,
      groupByServer,
    });

    return { groupByServer, points };
  }

  private async resolveTimeSeriesServerIds(
    organizationId: string,
    selection: GatewayMcpTimeSeriesSelection | undefined,
  ): Promise<string[] | undefined> {
    if (!selection) return undefined;
    if (selection.type === "ids") return [...new Set(selection.ids)];
    const matching = await this.repo.listMatching({
      organizationId,
      searchQuery: selection.searchQuery,
    });
    return matching.map(({ id }) => id);
  }

  async create(params: {
    organizationId: string;
    name: string;
    url: string;
    authType?: GatewayMcpAuthType;
    authHeaderName?: string | null;
    authHeaderPrefix?: string | null;
    authHeaderValue?: string;
    oauthRegistrationMode?: GatewayMcpOAuthRegistrationMode;
    oauthClientId?: string | null;
    oauthClientSecret?: string;
    oauthScopes?: string | null;
    disabledCapabilities?: GatewayMcpCapability[];
    session: OrgAuthedContext["session"];
  }): Promise<GatewayMcpServerRow> {
    const normalizedName = validateServerName(params.name);
    const normalizedUrl = await validateMcpServerUrl(params.url);
    const disabledCapabilities = dedupeCapabilities(
      params.disabledCapabilities ?? [],
    );
    const authConfig = this.resolveCreateAuthConfig({
      authType: params.authType ?? "NONE",
      authHeaderName: params.authHeaderName,
      authHeaderPrefix: params.authHeaderPrefix,
      authHeaderValue: params.authHeaderValue,
      oauthRegistrationMode: params.oauthRegistrationMode,
      oauthClientId: params.oauthClientId,
      oauthClientSecret: params.oauthClientSecret,
      oauthScopes: params.oauthScopes,
    });

    if (
      authConfig.authType === "API_KEY_SHARED" &&
      authConfig.authHeaderName &&
      params.authHeaderValue !== undefined
    ) {
      await this.credentialService.verifyHeader({
        url: normalizedUrl,
        header: this.credentialService.buildHeader({
          headerName: authConfig.authHeaderName,
          headerPrefix: authConfig.authHeaderPrefix,
          secretValue: params.authHeaderValue,
        }),
      });
    }

    const existingCount = await this.repo.countByOrganization(
      params.organizationId,
    );
    if (existingCount >= GATEWAY_MCP_SERVER_MAX_PER_ORGANIZATION) {
      throw new InvalidRequestError(
        `Organizations can have at most ${GATEWAY_MCP_SERVER_MAX_PER_ORGANIZATION} MCP servers`,
      );
    }

    let created: GatewayMcpServerRecord;
    try {
      created = await this.repo.create({
        organizationId: params.organizationId,
        name: normalizedName,
        url: normalizedUrl,
        authType: authConfig.authType,
        authHeaderName: authConfig.authHeaderName,
        authHeaderPrefix: authConfig.authHeaderPrefix,
        oauthConfig: authConfig.oauthConfig,
        encryptedCredential: authConfig.encryptedCredential,
        disabledCapabilities,
        createdBy: params.session.user.id,
      });
    } catch (error) {
      if (isUniqueConstraintError(error)) {
        throw new LangfuseConflictError(DUPLICATE_NAME_MESSAGE);
      }
      throw error;
    }

    await invalidateGatewayMcpServerCache(params.organizationId, [
      created.name,
    ]);
    await auditLog({
      session: params.session,
      orgId: params.organizationId,
      resourceType: "gatewayMcpServer",
      resourceId: created.id,
      action: "create",
      after: toAuditPayload(created),
    });

    return toRow(created, undefined);
  }

  async update(params: {
    organizationId: string;
    id: string;
    name?: string;
    url?: string;
    authType?: GatewayMcpAuthType;
    authHeaderName?: string | null;
    authHeaderPrefix?: string | null;
    authHeaderValue?: string;
    oauthRegistrationMode?: GatewayMcpOAuthRegistrationMode;
    oauthClientId?: string | null;
    oauthClientSecret?: string;
    oauthScopes?: string | null;
    disabledCapabilities?: GatewayMcpCapability[];
    session: OrgAuthedContext["session"];
  }): Promise<GatewayMcpServerRow> {
    const existing = await this.repo.findByIdWithCredentials({
      organizationId: params.organizationId,
      id: params.id,
    });
    if (!existing) {
      throw new LangfuseNotFoundError("MCP server not found");
    }

    const normalizedName =
      params.name !== undefined ? validateServerName(params.name) : undefined;
    const normalizedUrl =
      params.url !== undefined
        ? await validateMcpServerUrl(params.url)
        : undefined;
    const disabledCapabilities =
      params.disabledCapabilities !== undefined
        ? dedupeCapabilities(params.disabledCapabilities)
        : undefined;
    const isUrlOriginChanged =
      normalizedUrl !== undefined &&
      new URL(normalizedUrl).origin !== new URL(existing.url).origin;

    const authConfig = this.resolveUpdateAuthConfig({
      existing,
      authType: params.authType,
      authHeaderName: params.authHeaderName,
      authHeaderPrefix: params.authHeaderPrefix,
      authHeaderValue: params.authHeaderValue,
      oauthRegistrationMode: params.oauthRegistrationMode,
      oauthClientId: params.oauthClientId,
      oauthClientSecret: params.oauthClientSecret,
      oauthScopes: params.oauthScopes,
      isUrlOriginChanged,
    });

    const targetUrl = normalizedUrl ?? existing.url;
    if (
      authConfig.authType === "API_KEY_SHARED" &&
      authConfig.authHeaderName &&
      (authConfig.authChanged || targetUrl !== existing.url)
    ) {
      const headerToVerify =
        params.authHeaderValue !== undefined
          ? this.credentialService.buildHeader({
              headerName: authConfig.authHeaderName,
              headerPrefix: authConfig.authHeaderPrefix,
              secretValue: params.authHeaderValue,
            })
          : this.credentialService.decryptHeader({
              encryptedCredential: existing.encryptedCredential,
              headerName: authConfig.authHeaderName,
              headerPrefix: authConfig.authHeaderPrefix,
            });
      if (headerToVerify) {
        await this.credentialService.verifyHeader({
          url: targetUrl,
          header: headerToVerify,
        });
      }
    }

    if (
      authConfig.revokeSharedOAuthToken &&
      existing.authType === "OAUTH_SHARED" &&
      existing.oauthConfig
    ) {
      const existingSecrets = GatewayMcpOAuthService.decryptServerSecretPayload(
        existing.encryptedCredential,
      );
      if (existingSecrets?.token) {
        await this.oauthService.revokeTokenBestEffort({
          oauthConfig: existing.oauthConfig,
          clientSecret: existingSecrets.clientSecret ?? null,
          token: existingSecrets.token,
        });
      }
    }

    if (authConfig.clearUserCredentials && existing.authType === "OAUTH_USER") {
      const userCredentialsToRevoke =
        await this.repo.listAllUserEncryptedCredentials({
          organizationId: params.organizationId,
          serverId: existing.id,
        });
      await this.oauthService.revokeEncryptedUserTokensBestEffort({
        server: existing,
        encryptedCredentials: userCredentialsToRevoke.map(
          (row) => row.encryptedCredential,
        ),
      });
    }

    let updated: GatewayMcpServerRecord;
    try {
      updated = await this.repo.update({
        organizationId: params.organizationId,
        id: params.id,
        name: normalizedName,
        url: normalizedUrl,
        authType: authConfig.authType,
        authHeaderName: authConfig.authHeaderName,
        authHeaderPrefix: authConfig.authHeaderPrefix,
        oauthConfig: authConfig.oauthConfig,
        encryptedCredential: authConfig.encryptedCredential,
        disabledCapabilities,
        clearUserCredentials: authConfig.clearUserCredentials,
      });
    } catch (error) {
      if (isUniqueConstraintError(error)) {
        throw new LangfuseConflictError(DUPLICATE_NAME_MESSAGE);
      }
      throw error;
    }

    await invalidateGatewayMcpServerCache(params.organizationId, [
      existing.name,
      updated.name,
    ]);
    if (existing.url !== updated.url || authConfig.authChanged) {
      await invalidateGatewayMcpToolsCache(params.organizationId, updated.id);
    }
    await auditLog({
      session: params.session,
      orgId: params.organizationId,
      resourceType: "gatewayMcpServer",
      resourceId: updated.id,
      action: "update",
      before: toAuditPayload(existing),
      after: toAuditPayload(updated),
    });

    const userCredentialHints =
      isUserScopedAuthType(updated.authType) && !authConfig.clearUserCredentials
        ? await this.repo.listUserCredentialHints({
            organizationId: params.organizationId,
            userId: params.session.user.id,
            serverIds: [updated.id],
          })
        : new Map<string, GatewayMcpUserCredentialHint>();

    return toRow(updated, userCredentialHints.get(updated.id));
  }

  async delete(params: {
    organizationId: string;
    id: string;
    session: OrgAuthedContext["session"];
  }): Promise<{ id: string }> {
    const existing = await this.repo.findByIdWithCredentials({
      organizationId: params.organizationId,
      id: params.id,
    });
    if (!existing) {
      throw new LangfuseNotFoundError("MCP server not found");
    }

    if (existing.authType === "OAUTH_SHARED" && existing.oauthConfig) {
      const secrets = GatewayMcpOAuthService.decryptServerSecretPayload(
        existing.encryptedCredential,
      );
      if (secrets?.token) {
        await this.oauthService.revokeTokenBestEffort({
          oauthConfig: existing.oauthConfig,
          clientSecret: secrets.clientSecret ?? null,
          token: secrets.token,
        });
      }
    } else if (existing.authType === "OAUTH_USER" && existing.oauthConfig) {
      const userCredentialsToRevoke =
        await this.repo.listAllUserEncryptedCredentials({
          organizationId: params.organizationId,
          serverId: existing.id,
        });
      await this.oauthService.revokeEncryptedUserTokensBestEffort({
        server: existing,
        encryptedCredentials: userCredentialsToRevoke.map(
          (row) => row.encryptedCredential,
        ),
      });
    }

    await this.repo.delete({
      organizationId: params.organizationId,
      id: params.id,
    });

    await invalidateGatewayMcpServerCache(params.organizationId, [
      existing.name,
    ]);
    await invalidateGatewayMcpToolsCache(params.organizationId, existing.id);
    await auditLog({
      session: params.session,
      orgId: params.organizationId,
      resourceType: "gatewayMcpServer",
      resourceId: existing.id,
      action: "delete",
      before: toAuditPayload(existing),
    });

    return { id: existing.id };
  }

  private resolveCreateAuthConfig(params: {
    authType: GatewayMcpAuthType;
    authHeaderName?: string | null;
    authHeaderPrefix?: string | null;
    authHeaderValue?: string;
    oauthRegistrationMode?: GatewayMcpOAuthRegistrationMode;
    oauthClientId?: string | null;
    oauthClientSecret?: string;
    oauthScopes?: string | null;
  }): {
    authType: GatewayMcpAuthType;
    authHeaderName: string | null;
    authHeaderPrefix: string | null;
    oauthConfig: GatewayMcpStoredOAuthConfig | null;
    encryptedCredential: string | null;
  } {
    switch (params.authType) {
      case "NONE": {
        if (params.authHeaderValue !== undefined) {
          throw new InvalidRequestError(
            "Public MCP servers cannot store an API key",
          );
        }
        return {
          authType: "NONE",
          authHeaderName: null,
          authHeaderPrefix: null,
          oauthConfig: null,
          encryptedCredential: null,
        };
      }
      case "API_KEY_SHARED": {
        const headerName = validateAuthHeaderName(params.authHeaderName);
        const headerPrefix = validateAuthHeaderPrefix(params.authHeaderPrefix);
        if (!params.authHeaderValue?.trim()) {
          throw new InvalidRequestError(
            "Enter an API key for shared authentication",
          );
        }
        return {
          authType: "API_KEY_SHARED",
          authHeaderName: headerName,
          authHeaderPrefix: headerPrefix,
          oauthConfig: null,
          encryptedCredential: this.credentialService.encryptCredential(
            params.authHeaderValue,
          ),
        };
      }
      case "API_KEY_USER": {
        if (params.authHeaderValue !== undefined) {
          throw new InvalidRequestError(
            "Per-user MCP servers do not store a shared API key",
          );
        }
        const headerName = validateAuthHeaderName(params.authHeaderName);
        const headerPrefix = validateAuthHeaderPrefix(params.authHeaderPrefix);
        return {
          authType: "API_KEY_USER",
          authHeaderName: headerName,
          authHeaderPrefix: headerPrefix,
          oauthConfig: null,
          encryptedCredential: null,
        };
      }
      case "OAUTH_SHARED":
      case "OAUTH_USER": {
        if (params.authHeaderValue !== undefined) {
          throw new InvalidRequestError(
            "OAuth MCP servers do not store a static API key",
          );
        }
        const registrationMode = params.oauthRegistrationMode ?? "automatic";
        const scopes = validateOAuthScopes(params.oauthScopes);
        if (registrationMode === "static") {
          const clientId = validateOAuthClientId(params.oauthClientId);
          const clientSecret = params.oauthClientSecret?.trim()
            ? validateOAuthClientSecret(params.oauthClientSecret)
            : null;
          return {
            authType: params.authType,
            authHeaderName: null,
            authHeaderPrefix: null,
            oauthConfig: {
              ...defaultStoredOAuthConfig("static"),
              clientId,
              hasClientSecret: Boolean(clientSecret),
              scopes,
            },
            encryptedCredential:
              GatewayMcpOAuthService.encryptServerSecretPayload({
                v: 1,
                kind: "oauth_server",
                clientSecret,
                token: null,
              }),
          };
        }
        return {
          authType: params.authType,
          authHeaderName: null,
          authHeaderPrefix: null,
          oauthConfig: {
            ...defaultStoredOAuthConfig("automatic"),
            scopes,
          },
          encryptedCredential: null,
        };
      }
      default: {
        const exhaustive: never = params.authType;
        throw new InvalidRequestError(`Unsupported auth type: ${exhaustive}`);
      }
    }
  }

  private resolveUpdateAuthConfig(params: {
    existing: GatewayMcpServerWithCredentialsRecord;
    authType?: GatewayMcpAuthType;
    authHeaderName?: string | null;
    authHeaderPrefix?: string | null;
    authHeaderValue?: string;
    oauthRegistrationMode?: GatewayMcpOAuthRegistrationMode;
    oauthClientId?: string | null;
    oauthClientSecret?: string;
    oauthScopes?: string | null;
    isUrlOriginChanged: boolean;
  }): ResolvedAuthWriteConfig {
    const nextAuthType = params.authType ?? params.existing.authType;
    const isAuthTypeChanged = nextAuthType !== params.existing.authType;
    const wasUserScoped = isUserScopedAuthType(params.existing.authType);
    const wasSharedOAuth = params.existing.authType === "OAUTH_SHARED";

    switch (nextAuthType) {
      case "NONE": {
        if (params.authHeaderValue !== undefined) {
          throw new InvalidRequestError(
            "Public MCP servers cannot store an API key",
          );
        }
        return {
          authType: "NONE",
          authHeaderName: null,
          authHeaderPrefix: null,
          oauthConfig: null,
          encryptedCredential: null,
          clearUserCredentials: wasUserScoped,
          revokeSharedOAuthToken: wasSharedOAuth,
          authChanged:
            isAuthTypeChanged ||
            params.existing.authHeaderName !== null ||
            params.existing.authHeaderPrefix !== null ||
            params.existing.oauthConfig !== null ||
            params.existing.hasSharedCredential,
        };
      }
      case "API_KEY_SHARED": {
        const nextHeaderName = validateAuthHeaderName(
          params.authHeaderName !== undefined
            ? params.authHeaderName
            : params.existing.authHeaderName,
        );
        const nextHeaderPrefix = validateAuthHeaderPrefix(
          params.authHeaderPrefix !== undefined
            ? params.authHeaderPrefix
            : params.existing.authHeaderPrefix,
        );

        const encryptedCredential = this.resolveSharedCredentialUpdate({
          existing: params.existing,
          authHeaderValue: params.authHeaderValue,
          isUrlOriginChanged: params.isUrlOriginChanged,
        });

        return {
          authType: "API_KEY_SHARED",
          authHeaderName: nextHeaderName,
          authHeaderPrefix: nextHeaderPrefix,
          oauthConfig: null,
          encryptedCredential,
          clearUserCredentials: wasUserScoped,
          revokeSharedOAuthToken: wasSharedOAuth,
          authChanged:
            isAuthTypeChanged ||
            nextHeaderName !== params.existing.authHeaderName ||
            nextHeaderPrefix !== params.existing.authHeaderPrefix ||
            encryptedCredential !== undefined,
        };
      }
      case "API_KEY_USER": {
        if (params.authHeaderValue !== undefined) {
          throw new InvalidRequestError(
            "Per-user MCP servers do not store a shared API key",
          );
        }
        const nextHeaderName = validateAuthHeaderName(
          params.authHeaderName !== undefined
            ? params.authHeaderName
            : params.existing.authHeaderName,
        );
        const nextHeaderPrefix = validateAuthHeaderPrefix(
          params.authHeaderPrefix !== undefined
            ? params.authHeaderPrefix
            : params.existing.authHeaderPrefix,
        );
        const clearUserCredentials =
          wasUserScoped &&
          (params.existing.authType !== "API_KEY_USER" ||
            params.isUrlOriginChanged);

        return {
          authType: "API_KEY_USER",
          authHeaderName: nextHeaderName,
          authHeaderPrefix: nextHeaderPrefix,
          oauthConfig: null,
          encryptedCredential: null,
          clearUserCredentials,
          revokeSharedOAuthToken: wasSharedOAuth,
          authChanged:
            isAuthTypeChanged ||
            nextHeaderName !== params.existing.authHeaderName ||
            nextHeaderPrefix !== params.existing.authHeaderPrefix ||
            clearUserCredentials,
        };
      }
      case "OAUTH_SHARED":
      case "OAUTH_USER": {
        if (params.authHeaderValue !== undefined) {
          throw new InvalidRequestError(
            "OAuth MCP servers do not store a static API key",
          );
        }
        const wasOAuth = isOAuthAuthType(params.existing.authType);
        const existingOAuth = wasOAuth ? params.existing.oauthConfig : null;
        const existingSecrets = wasOAuth
          ? GatewayMcpOAuthService.decryptServerSecretPayload(
              params.existing.encryptedCredential,
            )
          : null;

        const nextMode =
          params.oauthRegistrationMode ??
          existingOAuth?.registrationMode ??
          "automatic";
        const nextScopes =
          params.oauthScopes !== undefined
            ? validateOAuthScopes(params.oauthScopes)
            : (existingOAuth?.scopes ?? null);

        const isModeChanged =
          !wasOAuth || existingOAuth?.registrationMode !== nextMode;

        if (nextMode === "static") {
          const nextClientId = validateOAuthClientId(
            params.oauthClientId !== undefined
              ? params.oauthClientId
              : existingOAuth?.clientId,
          );
          const isClientIdChanged =
            !wasOAuth || existingOAuth?.clientId !== nextClientId;
          const providedSecret =
            params.oauthClientSecret !== undefined &&
            params.oauthClientSecret.trim().length > 0
              ? validateOAuthClientSecret(params.oauthClientSecret)
              : undefined;
          const keepExistingSecret =
            providedSecret === undefined &&
            !isModeChanged &&
            !isClientIdChanged &&
            !params.isUrlOriginChanged;
          let nextClientSecret: string | null = null;
          if (providedSecret !== undefined) {
            nextClientSecret = providedSecret;
          } else if (keepExistingSecret) {
            nextClientSecret = existingSecrets?.clientSecret ?? null;
          }

          const mustResetTokens =
            isAuthTypeChanged ||
            isModeChanged ||
            isClientIdChanged ||
            params.isUrlOriginChanged;
          const preservedToken =
            nextAuthType === "OAUTH_SHARED" && !mustResetTokens
              ? (existingSecrets?.token ?? null)
              : null;

          const nextOAuthConfig: GatewayMcpStoredOAuthConfig = mustResetTokens
            ? {
                ...defaultStoredOAuthConfig("static"),
                clientId: nextClientId,
                hasClientSecret: Boolean(nextClientSecret),
                scopes: nextScopes,
              }
            : {
                ...(existingOAuth ?? defaultStoredOAuthConfig("static")),
                registrationMode: "static",
                clientId: nextClientId,
                hasClientSecret: Boolean(nextClientSecret),
                scopes: nextScopes,
              };

          return {
            authType: nextAuthType,
            authHeaderName: null,
            authHeaderPrefix: null,
            oauthConfig: nextOAuthConfig,
            encryptedCredential:
              GatewayMcpOAuthService.encryptServerSecretPayload({
                v: 1,
                kind: "oauth_server",
                clientSecret: nextClientSecret,
                token: preservedToken,
              }),
            clearUserCredentials:
              wasUserScoped &&
              (params.existing.authType !== "OAUTH_USER" || mustResetTokens),
            revokeSharedOAuthToken: wasSharedOAuth && mustResetTokens,
            authChanged:
              isAuthTypeChanged ||
              isModeChanged ||
              isClientIdChanged ||
              providedSecret !== undefined ||
              nextScopes !== (existingOAuth?.scopes ?? null) ||
              params.isUrlOriginChanged,
          };
        }

        // Automatic mode (CIMD -> DCR fallback)
        const mustResetTokens =
          isAuthTypeChanged || isModeChanged || params.isUrlOriginChanged;
        const preservedToken =
          nextAuthType === "OAUTH_SHARED" && !mustResetTokens
            ? (existingSecrets?.token ?? null)
            : null;
        const preservedDcrSecret = !mustResetTokens
          ? (existingSecrets?.clientSecret ?? null)
          : null;

        const nextOAuthConfig: GatewayMcpStoredOAuthConfig = mustResetTokens
          ? {
              ...defaultStoredOAuthConfig("automatic"),
              scopes: nextScopes,
            }
          : {
              ...(existingOAuth ?? defaultStoredOAuthConfig("automatic")),
              registrationMode: "automatic",
              scopes: nextScopes,
            };

        return {
          authType: nextAuthType,
          authHeaderName: null,
          authHeaderPrefix: null,
          oauthConfig: nextOAuthConfig,
          encryptedCredential:
            GatewayMcpOAuthService.encryptServerSecretPayload({
              v: 1,
              kind: "oauth_server",
              clientSecret: preservedDcrSecret,
              token: preservedToken,
            }),
          clearUserCredentials:
            wasUserScoped &&
            (params.existing.authType !== "OAUTH_USER" || mustResetTokens),
          revokeSharedOAuthToken: wasSharedOAuth && mustResetTokens,
          authChanged:
            isAuthTypeChanged ||
            isModeChanged ||
            nextScopes !== (existingOAuth?.scopes ?? null) ||
            params.isUrlOriginChanged,
        };
      }
      default: {
        const exhaustive: never = nextAuthType;
        throw new InvalidRequestError(`Unsupported auth type: ${exhaustive}`);
      }
    }
  }

  private resolveSharedCredentialUpdate(params: {
    existing: GatewayMcpServerWithCredentialsRecord;
    authHeaderValue?: string;
    isUrlOriginChanged: boolean;
  }): string | undefined {
    if (params.authHeaderValue !== undefined) {
      return this.credentialService.encryptCredential(params.authHeaderValue);
    }
    if (
      params.existing.authType !== "API_KEY_SHARED" ||
      !params.existing.encryptedCredential
    ) {
      throw new InvalidRequestError(
        "Enter an API key for shared authentication",
      );
    }
    if (params.isUrlOriginChanged) {
      throw new InvalidRequestError(
        "A new API key is required when changing the server URL origin",
      );
    }
    return undefined;
  }
}

function validateServerName(rawName: string): string {
  const trimmed = rawName.trim();
  const error = getGatewayMcpServerNameError(trimmed);
  if (error) {
    throw new InvalidRequestError(error);
  }
  return trimmed;
}

function validateAuthHeaderName(rawName: string | null | undefined): string {
  const parsed = GatewayMcpAuthHeaderNameSchema.safeParse(rawName ?? "");
  if (!parsed.success) {
    throw new InvalidRequestError(
      parsed.error.issues[0]?.message ?? "Invalid header name.",
    );
  }
  return parsed.data;
}

function validateAuthHeaderPrefix(
  rawPrefix: string | null | undefined,
): string | null {
  const parsed = GatewayMcpAuthHeaderPrefixSchema.safeParse(rawPrefix ?? "");
  if (!parsed.success) {
    throw new InvalidRequestError(
      parsed.error.issues[0]?.message ?? "Invalid header prefix.",
    );
  }
  return parsed.data || null;
}

async function validateMcpServerUrl(rawUrl: string): Promise<string> {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new InvalidRequestError("MCP server URL must be a valid URL");
  }

  if (parsed.username || parsed.password) {
    throw new InvalidRequestError(
      "MCP server URL must not include embedded credentials",
    );
  }
  if (parsed.hash || trimmed.includes("#")) {
    throw new InvalidRequestError("MCP server URL must not include a fragment");
  }

  try {
    await validateLlmConnectionBaseURL(trimmed);
  } catch (error) {
    throw new InvalidRequestError(
      `Invalid MCP server URL: ${error instanceof Error ? error.message : "Unknown error"}`,
    );
  }

  return trimmed;
}

function dedupeCapabilities(
  capabilities: readonly GatewayMcpCapability[],
): GatewayMcpCapability[] {
  return [...new Set(capabilities)];
}

function isUniqueConstraintError(error: unknown): boolean {
  return (
    error instanceof Prisma.PrismaClientKnownRequestError &&
    error.code === "P2002"
  );
}

function toRow(
  record: GatewayMcpServerRecord,
  userCredentialHint: GatewayMcpUserCredentialHint | undefined,
): GatewayMcpServerRow {
  return {
    id: record.id,
    name: record.name,
    url: record.url,
    authType: record.authType,
    authHeaderName: record.authHeaderName,
    authHeaderPrefix: record.authHeaderPrefix,
    oauthConfig: GatewayMcpOAuthService.toPublicOAuthConfig(record.oauthConfig),
    hasSharedCredential: record.hasSharedCredential,
    hasUserCredential: userCredentialHint !== undefined,
    userCredentialDisplayKey: userCredentialHint?.displaySecretKey ?? null,
    userCredentialExpiresAt: userCredentialHint?.expiresAt ?? null,
    disabledCapabilities: record.disabledCapabilities,
    createdBy: record.createdBy,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  };
}

function toAuditPayload(record: GatewayMcpServerRecord) {
  return {
    id: record.id,
    name: record.name,
    url: record.url,
    authType: record.authType,
    authHeaderName: record.authHeaderName,
    authHeaderPrefix: record.authHeaderPrefix,
    oauthRegistrationMode: record.oauthConfig?.registrationMode ?? null,
    oauthHasClientSecret: record.oauthConfig?.hasClientSecret ?? false,
    hasSharedCredential: record.hasSharedCredential,
    disabledCapabilities: record.disabledCapabilities,
  };
}

function isUserScopedAuthType(authType: GatewayMcpAuthType): boolean {
  return authType === "API_KEY_USER" || authType === "OAUTH_USER";
}

function isOAuthAuthType(authType: GatewayMcpAuthType): boolean {
  return authType === "OAUTH_SHARED" || authType === "OAUTH_USER";
}

function validateOAuthClientId(rawValue: string | null | undefined): string {
  const parsed = GatewayMcpOAuthClientIdSchema.safeParse(rawValue ?? "");
  if (!parsed.success) {
    throw new InvalidRequestError(
      parsed.error.issues[0]?.message ?? "Enter an OAuth client ID.",
    );
  }
  return parsed.data;
}

function validateOAuthClientSecret(rawValue: string): string {
  const parsed = GatewayMcpOAuthClientSecretSchema.safeParse(rawValue);
  if (!parsed.success) {
    throw new InvalidRequestError(
      parsed.error.issues[0]?.message ?? "Invalid OAuth client secret.",
    );
  }
  return parsed.data;
}

function validateOAuthScopes(
  rawValue: string | null | undefined,
): string | null {
  if (rawValue === undefined || rawValue === null) return null;
  const parsed = GatewayMcpOAuthScopesSchema.safeParse(rawValue);
  if (!parsed.success) {
    throw new InvalidRequestError(
      parsed.error.issues[0]?.message ?? "Invalid OAuth scopes.",
    );
  }
  return parsed.data.length > 0 ? parsed.data : null;
}
