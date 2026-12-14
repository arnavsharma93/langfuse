import { LangfuseNotFoundError } from "@langfuse/shared";
import {
  type GatewayMcpAuthType,
  type GatewayMcpCapability,
  Prisma,
  type PrismaClient,
} from "@langfuse/shared/src/db";
import { escapeSqlLikePattern } from "@langfuse/shared/src/server";

import {
  type GatewayMcpStoredOAuthConfig,
  GatewayMcpStoredOAuthConfigSchema,
} from "@/src/features/ai-gateway/types/gatewayMcpServer";

const mcpServerSelectWithCredentials = {
  id: true,
  organizationId: true,
  name: true,
  url: true,
  authType: true,
  authHeaderName: true,
  authHeaderPrefix: true,
  oauthConfig: true,
  encryptedCredential: true,
  disabledCapabilities: true,
  createdBy: true,
  createdAt: true,
  updatedAt: true,
} satisfies Prisma.GatewayMcpServerSelect;

type GatewayMcpServerRawRecord = Prisma.GatewayMcpServerGetPayload<{
  select: typeof mcpServerSelectWithCredentials;
}>;

export type GatewayMcpServerRecord = {
  id: string;
  organizationId: string;
  name: string;
  url: string;
  authType: GatewayMcpAuthType;
  authHeaderName: string | null;
  authHeaderPrefix: string | null;
  oauthConfig: GatewayMcpStoredOAuthConfig | null;
  hasSharedCredential: boolean;
  disabledCapabilities: GatewayMcpCapability[];
  createdBy: string | null;
  createdAt: Date;
  updatedAt: Date;
};

export type GatewayMcpUserCredentialHint = {
  displaySecretKey: string | null;
  expiresAt: Date | null;
};

/** Execution-only record that retains encrypted credentials for resolve and tool discovery. */
export type GatewayMcpServerWithCredentialsRecord = GatewayMcpServerRecord & {
  encryptedCredential: string | null;
};

/** Snapshot of OAuth credentials removed by a committed write, used for post-commit RFC 7009 revocation. */
export type RemovedOAuthCredentialsSnapshot = {
  authType: GatewayMcpAuthType;
  oauthConfig: GatewayMcpStoredOAuthConfig | null;
  encryptedCredential: string | null;
  userEncryptedCredentials: string[];
};

const defaultOAuthConfigForPatch = (
  registrationMode: "automatic" | "static",
): GatewayMcpStoredOAuthConfig => ({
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
});

export class GatewayMcpServerRepository {
  constructor(private readonly prisma: PrismaClient) {}

  async list(params: {
    organizationId: string;
    searchQuery?: string;
    page: number;
    limit: number;
  }): Promise<{ servers: GatewayMcpServerRecord[]; totalCount: number }> {
    const where = buildSearchWhere(params.organizationId, params.searchQuery);

    const [servers, totalCount] = await Promise.all([
      this.prisma.gatewayMcpServer.findMany({
        where,
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        skip: params.page * params.limit,
        take: params.limit,
        select: mcpServerSelectWithCredentials,
      }),
      this.prisma.gatewayMcpServer.count({ where }),
    ]);

    return { servers: servers.map(toSafeRecord), totalCount };
  }

  async listMatching(params: {
    organizationId: string;
    searchQuery?: string;
  }): Promise<{ id: string; name: string }[]> {
    const where = buildSearchWhere(params.organizationId, params.searchQuery);
    return this.prisma.gatewayMcpServer.findMany({
      where,
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      select: { id: true, name: true },
    });
  }

  async findByNameWithCredentials(params: {
    organizationId: string;
    name: string;
    userId?: string;
  }): Promise<
    | (GatewayMcpServerWithCredentialsRecord & {
        userEncryptedCredential?: string | null;
      })
    | null
  > {
    const row = await this.prisma.gatewayMcpServer.findUnique({
      where: {
        organizationId_name: {
          organizationId: params.organizationId,
          name: params.name,
        },
      },
      select: {
        ...mcpServerSelectWithCredentials,
        ...(params.userId
          ? {
              userCredentials: {
                where: { userId: params.userId },
                take: 1,
                select: { encryptedCredential: true },
              },
            }
          : {}),
      },
    });
    if (!row) return null;
    const base = toRecordWithCredentials(row);
    if (!params.userId) return base;
    const userCredentials =
      "userCredentials" in row && Array.isArray(row.userCredentials)
        ? (row.userCredentials as Array<{ encryptedCredential: string }>)
        : [];
    return {
      ...base,
      userEncryptedCredential: userCredentials[0]?.encryptedCredential ?? null,
    };
  }

  async findById(params: {
    organizationId: string;
    id: string;
  }): Promise<GatewayMcpServerRecord | null> {
    const row = await this.prisma.gatewayMcpServer.findFirst({
      where: {
        id: params.id,
        organizationId: params.organizationId,
      },
      select: mcpServerSelectWithCredentials,
    });
    return row ? toSafeRecord(row) : null;
  }

  async findByIdWithCredentials(params: {
    organizationId: string;
    id: string;
  }): Promise<GatewayMcpServerWithCredentialsRecord | null> {
    const row = await this.prisma.gatewayMcpServer.findFirst({
      where: {
        id: params.id,
        organizationId: params.organizationId,
      },
      select: mcpServerSelectWithCredentials,
    });
    return row ? toRecordWithCredentials(row) : null;
  }

  async countByOrganization(organizationId: string): Promise<number> {
    return this.prisma.gatewayMcpServer.count({
      where: { organizationId },
    });
  }

  async create(params: {
    organizationId: string;
    name: string;
    url: string;
    authType: GatewayMcpAuthType;
    authHeaderName: string | null;
    authHeaderPrefix: string | null;
    oauthConfig?: GatewayMcpStoredOAuthConfig | null;
    encryptedCredential: string | null;
    disabledCapabilities: GatewayMcpCapability[];
    createdBy: string | null;
  }): Promise<GatewayMcpServerRecord> {
    const row = await this.prisma.gatewayMcpServer.create({
      data: {
        organizationId: params.organizationId,
        name: params.name,
        url: params.url,
        authType: params.authType,
        authHeaderName: params.authHeaderName,
        authHeaderPrefix: params.authHeaderPrefix,
        oauthConfig:
          params.oauthConfig === undefined
            ? Prisma.DbNull
            : (params.oauthConfig ?? Prisma.DbNull),
        encryptedCredential: params.encryptedCredential,
        disabledCapabilities: params.disabledCapabilities,
        createdBy: params.createdBy,
      },
      select: mcpServerSelectWithCredentials,
    });
    return toSafeRecord(row);
  }

  async update(params: {
    organizationId: string;
    id: string;
    name?: string;
    url?: string;
    authType?: GatewayMcpAuthType;
    authHeaderName?: string | null;
    authHeaderPrefix?: string | null;
    oauthConfig?: GatewayMcpStoredOAuthConfig | null;
    oauthConfigPatch?: Partial<GatewayMcpStoredOAuthConfig>;
    encryptedCredential?: string | null;
    transformEncryptedCredential?: (
      currentEncryptedCredential: string | null,
    ) => string | null;
    disabledCapabilities?: GatewayMcpCapability[];
    clearUserCredentials?: boolean;
    captureRemovedOAuth?: boolean;
  }): Promise<{
    server: GatewayMcpServerRecord;
    removedOAuth: RemovedOAuthCredentialsSnapshot | null;
  }> {
    const baseUpdateData: Prisma.GatewayMcpServerUpdateInput = {
      ...(params.name !== undefined ? { name: params.name } : {}),
      ...(params.url !== undefined ? { url: params.url } : {}),
      ...(params.authType !== undefined ? { authType: params.authType } : {}),
      ...(params.authHeaderName !== undefined
        ? { authHeaderName: params.authHeaderName }
        : {}),
      ...(params.authHeaderPrefix !== undefined
        ? { authHeaderPrefix: params.authHeaderPrefix }
        : {}),
      ...(params.oauthConfig !== undefined
        ? { oauthConfig: params.oauthConfig ?? Prisma.DbNull }
        : {}),
      ...(params.encryptedCredential !== undefined
        ? { encryptedCredential: params.encryptedCredential }
        : {}),
      ...(params.disabledCapabilities !== undefined
        ? { disabledCapabilities: params.disabledCapabilities }
        : {}),
    };

    const needsTransaction = Boolean(
      params.clearUserCredentials ||
      params.oauthConfigPatch ||
      params.transformEncryptedCredential ||
      params.captureRemovedOAuth,
    );

    if (!needsTransaction) {
      const row = await this.prisma.gatewayMcpServer.update({
        where: {
          id: params.id,
          organizationId: params.organizationId,
        },
        data: baseUpdateData,
        select: mcpServerSelectWithCredentials,
      });
      return { server: toSafeRecord(row), removedOAuth: null };
    }

    return this.prisma.$transaction(async (tx) => {
      // Lock the parent server row first in the same order as upsertUserCredential
      // (FOR SHARE), preventing TOCTOU races, deadlocks, and stale-snapshot overwrites
      // against concurrent OAuth token refreshes or registrations.
      const [currentServer] = await tx.$queryRaw<
        Array<{
          auth_type: GatewayMcpAuthType;
          oauth_config: unknown;
          encrypted_credential: string | null;
        }>
      >`
        SELECT "auth_type", "oauth_config", "encrypted_credential"
        FROM "gateway_mcp_servers"
        WHERE "id" = ${params.id} AND "organization_id" = ${params.organizationId}
        FOR UPDATE
      `;
      if (!currentServer) {
        throw new LangfuseNotFoundError("MCP server not found");
      }

      const currentOAuth = parseStoredOAuthConfig(currentServer.oauth_config);
      const updateData: Prisma.GatewayMcpServerUpdateInput = {
        ...baseUpdateData,
      };
      if (params.oauthConfigPatch !== undefined) {
        updateData.oauthConfig = {
          ...(currentOAuth ??
            defaultOAuthConfigForPatch(
              params.oauthConfigPatch.registrationMode ?? "automatic",
            )),
          ...params.oauthConfigPatch,
        };
      }
      if (params.transformEncryptedCredential !== undefined) {
        updateData.encryptedCredential = params.transformEncryptedCredential(
          currentServer.encrypted_credential,
        );
      }

      const row = await tx.gatewayMcpServer.update({
        where: {
          id: params.id,
          organizationId: params.organizationId,
        },
        data: updateData,
        select: mcpServerSelectWithCredentials,
      });

      let deletedUserCredentials: string[] = [];
      if (params.clearUserCredentials) {
        if (currentServer.auth_type === "OAUTH_USER") {
          const userRows = await tx.gatewayMcpUserCredential.findMany({
            where: {
              organizationId: params.organizationId,
              serverId: params.id,
            },
            select: { encryptedCredential: true },
          });
          deletedUserCredentials = userRows.map((r) => r.encryptedCredential);
        }
        await tx.gatewayMcpUserCredential.deleteMany({
          where: {
            organizationId: params.organizationId,
            serverId: params.id,
          },
        });
      }

      const removedOAuth: RemovedOAuthCredentialsSnapshot | null =
        params.captureRemovedOAuth || params.clearUserCredentials
          ? {
              authType: currentServer.auth_type,
              oauthConfig: currentOAuth,
              encryptedCredential: currentServer.encrypted_credential,
              userEncryptedCredentials: deletedUserCredentials,
            }
          : null;

      return { server: toSafeRecord(row), removedOAuth };
    });
  }

  async delete(params: { organizationId: string; id: string }): Promise<{
    server: GatewayMcpServerRecord;
    removedOAuth: RemovedOAuthCredentialsSnapshot | null;
  }> {
    return this.prisma.$transaction(async (tx) => {
      const [currentServer] = await tx.$queryRaw<
        Array<{
          auth_type: GatewayMcpAuthType;
          oauth_config: unknown;
          encrypted_credential: string | null;
        }>
      >`
        SELECT "auth_type", "oauth_config", "encrypted_credential"
        FROM "gateway_mcp_servers"
        WHERE "id" = ${params.id} AND "organization_id" = ${params.organizationId}
        FOR UPDATE
      `;
      if (!currentServer) {
        throw new LangfuseNotFoundError("MCP server not found");
      }

      let userEncryptedCredentials: string[] = [];
      if (currentServer.auth_type === "OAUTH_USER") {
        const userRows = await tx.gatewayMcpUserCredential.findMany({
          where: {
            organizationId: params.organizationId,
            serverId: params.id,
          },
          select: { encryptedCredential: true },
        });
        userEncryptedCredentials = userRows.map((r) => r.encryptedCredential);
      }

      const row = await tx.gatewayMcpServer.delete({
        where: {
          id: params.id,
          organizationId: params.organizationId,
        },
        select: mcpServerSelectWithCredentials,
      });

      const currentOAuth = parseStoredOAuthConfig(currentServer.oauth_config);
      const removedOAuth: RemovedOAuthCredentialsSnapshot | null =
        currentServer.auth_type === "OAUTH_SHARED" ||
        currentServer.auth_type === "OAUTH_USER"
          ? {
              authType: currentServer.auth_type,
              oauthConfig: currentOAuth,
              encryptedCredential: currentServer.encrypted_credential,
              userEncryptedCredentials,
            }
          : null;

      return { server: toSafeRecord(row), removedOAuth };
    });
  }

  async findUserEncryptedCredential(params: {
    organizationId: string;
    serverId: string;
    userId: string;
  }): Promise<string | null> {
    const row = await this.prisma.gatewayMcpUserCredential.findUnique({
      where: {
        organizationId_serverId_userId: {
          organizationId: params.organizationId,
          serverId: params.serverId,
          userId: params.userId,
        },
      },
      select: { encryptedCredential: true },
    });
    return row?.encryptedCredential ?? null;
  }

  async listUserCredentialHints(params: {
    organizationId: string;
    userId: string;
    serverIds: readonly string[];
  }): Promise<Map<string, GatewayMcpUserCredentialHint>> {
    if (params.serverIds.length === 0) return new Map();
    const rows = await this.prisma.gatewayMcpUserCredential.findMany({
      where: {
        organizationId: params.organizationId,
        userId: params.userId,
        serverId: { in: [...params.serverIds] },
      },
      select: { serverId: true, displaySecretKey: true, expiresAt: true },
    });
    return new Map(
      rows.map(({ serverId, displaySecretKey, expiresAt }) => [
        serverId,
        { displaySecretKey, expiresAt },
      ]),
    );
  }

  async upsertUserCredential(params: {
    organizationId: string;
    serverId: string;
    userId: string;
    encryptedCredential: string;
    displaySecretKey: string;
    expectedServer: {
      urlOrigin: string;
      authHeaderName: string;
      authHeaderPrefix: string | null;
    };
  }): Promise<{ id: string } | null> {
    const expectedServer = params.expectedServer;
    return this.prisma.$transaction(async (tx) => {
      const [currentServer] = await tx.$queryRaw<
        Array<{
          url: string;
          auth_type: GatewayMcpAuthType;
          auth_header_name: string | null;
          auth_header_prefix: string | null;
        }>
      >`
        SELECT "url", "auth_type", "auth_header_name", "auth_header_prefix"
        FROM "gateway_mcp_servers"
        WHERE "id" = ${params.serverId} AND "organization_id" = ${params.organizationId}
        FOR SHARE
      `;
      if (
        !currentServer ||
        currentServer.auth_type !== "API_KEY_USER" ||
        new URL(currentServer.url).origin !== expectedServer.urlOrigin ||
        currentServer.auth_header_name !== expectedServer.authHeaderName ||
        currentServer.auth_header_prefix !== expectedServer.authHeaderPrefix
      ) {
        return null;
      }

      return tx.gatewayMcpUserCredential.upsert({
        where: {
          organizationId_serverId_userId: {
            organizationId: params.organizationId,
            serverId: params.serverId,
            userId: params.userId,
          },
        },
        create: {
          organizationId: params.organizationId,
          serverId: params.serverId,
          userId: params.userId,
          encryptedCredential: params.encryptedCredential,
          displaySecretKey: params.displaySecretKey,
        },
        update: {
          encryptedCredential: params.encryptedCredential,
          displaySecretKey: params.displaySecretKey,
        },
        select: { id: true },
      });
    });
  }

  async upsertUserOAuthCredentialIfServerMatches(params: {
    organizationId: string;
    serverId: string;
    userId: string;
    encryptedCredential: string;
    expiresAt: Date | null;
    expectedServer: {
      urlOrigin: string;
      clientId: string;
      issuer: string;
    };
  }): Promise<{ id: string } | null> {
    return this.prisma.$transaction(async (tx) => {
      const [currentServer] = await tx.$queryRaw<
        Array<{
          url: string;
          auth_type: GatewayMcpAuthType;
          oauth_config: unknown;
        }>
      >`
        SELECT "url", "auth_type", "oauth_config"
        FROM "gateway_mcp_servers"
        WHERE "id" = ${params.serverId} AND "organization_id" = ${params.organizationId}
        FOR SHARE
      `;
      const currentOAuth = parseStoredOAuthConfig(currentServer?.oauth_config);
      if (
        !currentServer ||
        currentServer.auth_type !== "OAUTH_USER" ||
        new URL(currentServer.url).origin !== params.expectedServer.urlOrigin ||
        currentOAuth?.clientId !== params.expectedServer.clientId ||
        currentOAuth?.issuer !== params.expectedServer.issuer
      ) {
        return null;
      }

      return tx.gatewayMcpUserCredential.upsert({
        where: {
          organizationId_serverId_userId: {
            organizationId: params.organizationId,
            serverId: params.serverId,
            userId: params.userId,
          },
        },
        create: {
          organizationId: params.organizationId,
          serverId: params.serverId,
          userId: params.userId,
          encryptedCredential: params.encryptedCredential,
          displaySecretKey: null,
          expiresAt: params.expiresAt,
        },
        update: {
          encryptedCredential: params.encryptedCredential,
          displaySecretKey: null,
          expiresAt: params.expiresAt,
        },
        select: { id: true },
      });
    });
  }

  async updateUserOAuthCredentialIfUnchanged(params: {
    organizationId: string;
    serverId: string;
    userId: string;
    previousEncryptedCredential: string;
    nextEncryptedCredential: string;
    expiresAt: Date | null;
    expectedServer: {
      urlOrigin: string;
      issuer: string;
    };
  }): Promise<boolean> {
    return this.prisma.$transaction(async (tx) => {
      const [currentServer] = await tx.$queryRaw<
        Array<{
          url: string;
          auth_type: GatewayMcpAuthType;
          oauth_config: unknown;
        }>
      >`
        SELECT "url", "auth_type", "oauth_config"
        FROM "gateway_mcp_servers"
        WHERE "id" = ${params.serverId} AND "organization_id" = ${params.organizationId}
        FOR SHARE
      `;
      const currentOAuth = parseStoredOAuthConfig(currentServer?.oauth_config);
      if (
        !currentServer ||
        currentServer.auth_type !== "OAUTH_USER" ||
        new URL(currentServer.url).origin !== params.expectedServer.urlOrigin ||
        currentOAuth?.issuer !== params.expectedServer.issuer
      ) {
        return false;
      }

      const result = await tx.gatewayMcpUserCredential.updateMany({
        where: {
          organizationId: params.organizationId,
          serverId: params.serverId,
          userId: params.userId,
          encryptedCredential: params.previousEncryptedCredential,
        },
        data: {
          encryptedCredential: params.nextEncryptedCredential,
          expiresAt: params.expiresAt,
        },
      });
      return result.count > 0;
    });
  }

  async deleteUserOAuthCredentialIfUnchanged(params: {
    organizationId: string;
    serverId: string;
    userId: string;
    previousEncryptedCredential: string;
  }): Promise<boolean> {
    const result = await this.prisma.gatewayMcpUserCredential.deleteMany({
      where: {
        organizationId: params.organizationId,
        serverId: params.serverId,
        userId: params.userId,
        encryptedCredential: params.previousEncryptedCredential,
      },
    });
    return result.count > 0;
  }

  async updateSharedOAuthTokenIfServerMatches(params: {
    organizationId: string;
    serverId: string;
    expectedServer: {
      urlOrigin: string;
      clientId: string;
      issuer: string;
      previousEncryptedCredential?: string | null;
    };
    nextEncryptedCredential: string | null;
    oauthConfigPatch: Partial<GatewayMcpStoredOAuthConfig>;
  }): Promise<boolean> {
    return this.prisma.$transaction(async (tx) => {
      const [currentServer] = await tx.$queryRaw<
        Array<{
          url: string;
          auth_type: GatewayMcpAuthType;
          oauth_config: unknown;
          encrypted_credential: string | null;
        }>
      >`
        SELECT "url", "auth_type", "oauth_config", "encrypted_credential"
        FROM "gateway_mcp_servers"
        WHERE "id" = ${params.serverId} AND "organization_id" = ${params.organizationId}
        FOR UPDATE
      `;
      const currentOAuth = parseStoredOAuthConfig(currentServer?.oauth_config);
      if (
        !currentServer ||
        currentServer.auth_type !== "OAUTH_SHARED" ||
        new URL(currentServer.url).origin !== params.expectedServer.urlOrigin ||
        currentOAuth?.clientId !== params.expectedServer.clientId ||
        currentOAuth?.issuer !== params.expectedServer.issuer
      ) {
        return false;
      }
      if (
        params.expectedServer.previousEncryptedCredential !== undefined &&
        currentServer.encrypted_credential !==
          params.expectedServer.previousEncryptedCredential
      ) {
        return false;
      }

      const mergedConfig: GatewayMcpStoredOAuthConfig = {
        ...currentOAuth,
        ...params.oauthConfigPatch,
      };
      await tx.gatewayMcpServer.update({
        where: {
          id: params.serverId,
          organizationId: params.organizationId,
        },
        data: {
          oauthConfig: mergedConfig,
          encryptedCredential: params.nextEncryptedCredential,
        },
        select: { id: true },
      });
      return true;
    });
  }

  async updateServerOAuthRegistrationIfMatches(params: {
    organizationId: string;
    serverId: string;
    expectedAuthType: "OAUTH_SHARED" | "OAUTH_USER";
    expectedUrlOrigin: string;
    expectedRegistrationMode: "automatic" | "static";
    oauthConfigPatch: Partial<GatewayMcpStoredOAuthConfig>;
    nextEncryptedCredential?: string | null;
    clearUserCredentials?: boolean;
  }): Promise<
    | { updated: false }
    | { updated: true; removedOAuth: RemovedOAuthCredentialsSnapshot }
  > {
    return this.prisma.$transaction(async (tx) => {
      const [currentServer] = await tx.$queryRaw<
        Array<{
          url: string;
          auth_type: GatewayMcpAuthType;
          oauth_config: unknown;
          encrypted_credential: string | null;
        }>
      >`
        SELECT "url", "auth_type", "oauth_config", "encrypted_credential"
        FROM "gateway_mcp_servers"
        WHERE "id" = ${params.serverId} AND "organization_id" = ${params.organizationId}
        FOR UPDATE
      `;
      const currentOAuth = parseStoredOAuthConfig(currentServer?.oauth_config);
      if (
        !currentServer ||
        currentServer.auth_type !== params.expectedAuthType ||
        new URL(currentServer.url).origin !== params.expectedUrlOrigin ||
        (currentOAuth?.registrationMode ?? "automatic") !==
          params.expectedRegistrationMode
      ) {
        return { updated: false };
      }

      const mergedConfig: GatewayMcpStoredOAuthConfig = {
        ...(currentOAuth ??
          defaultOAuthConfigForPatch(params.expectedRegistrationMode)),
        ...params.oauthConfigPatch,
      };
      await tx.gatewayMcpServer.update({
        where: {
          id: params.serverId,
          organizationId: params.organizationId,
        },
        data: {
          oauthConfig: mergedConfig,
          ...(params.nextEncryptedCredential !== undefined
            ? { encryptedCredential: params.nextEncryptedCredential }
            : {}),
        },
        select: { id: true },
      });

      let deletedUserCredentials: string[] = [];
      if (params.clearUserCredentials) {
        const userRows = await tx.gatewayMcpUserCredential.findMany({
          where: {
            organizationId: params.organizationId,
            serverId: params.serverId,
          },
          select: { encryptedCredential: true },
        });
        deletedUserCredentials = userRows.map((r) => r.encryptedCredential);
        await tx.gatewayMcpUserCredential.deleteMany({
          where: {
            organizationId: params.organizationId,
            serverId: params.serverId,
          },
        });
      }

      return {
        updated: true,
        removedOAuth: {
          authType: currentServer.auth_type,
          oauthConfig: currentOAuth,
          encryptedCredential: currentServer.encrypted_credential,
          userEncryptedCredentials: deletedUserCredentials,
        },
      };
    });
  }

  async listUserCredentials(params: {
    organizationId: string;
    serverId: string;
    searchQuery?: string;
    page: number;
    limit: number;
  }) {
    const trimmedSearch = params.searchQuery?.trim();
    const escapedSearch = trimmedSearch
      ? escapeSqlLikePattern(trimmedSearch)
      : undefined;
    const where: Prisma.GatewayMcpUserCredentialWhereInput = {
      organizationId: params.organizationId,
      serverId: params.serverId,
      ...(escapedSearch
        ? {
            user: {
              OR: [
                { name: { contains: escapedSearch, mode: "insensitive" } },
                { email: { contains: escapedSearch, mode: "insensitive" } },
              ],
            },
          }
        : {}),
    };

    const [credentials, totalCount] = await Promise.all([
      this.prisma.gatewayMcpUserCredential.findMany({
        where,
        orderBy: [{ updatedAt: "desc" }, { id: "desc" }],
        skip: params.page * params.limit,
        take: params.limit,
        select: {
          id: true,
          userId: true,
          displaySecretKey: true,
          expiresAt: true,
          createdAt: true,
          updatedAt: true,
          user: {
            select: {
              id: true,
              name: true,
              email: true,
              image: true,
            },
          },
        },
      }),
      this.prisma.gatewayMcpUserCredential.count({ where }),
    ]);

    return { credentials, totalCount };
  }

  async deleteUserCredentials(params: {
    organizationId: string;
    serverId: string;
    userIds: readonly string[];
  }): Promise<
    Array<{ id: string; userId: string; encryptedCredential: string }>
  > {
    if (params.userIds.length === 0) return [];
    return this.prisma.$transaction(async (tx) => {
      const existing = await tx.gatewayMcpUserCredential.findMany({
        where: {
          organizationId: params.organizationId,
          serverId: params.serverId,
          userId: { in: [...params.userIds] },
        },
        select: { id: true, userId: true, encryptedCredential: true },
      });
      if (existing.length > 0) {
        await tx.gatewayMcpUserCredential.deleteMany({
          where: { id: { in: existing.map(({ id }) => id) } },
        });
      }
      return existing;
    });
  }
}

function parseStoredOAuthConfig(
  raw: unknown,
): GatewayMcpStoredOAuthConfig | null {
  if (raw === null || raw === undefined) return null;
  const parsed = GatewayMcpStoredOAuthConfigSchema.safeParse(raw);
  return parsed.success ? parsed.data : null;
}

function toSafeRecord(row: GatewayMcpServerRawRecord): GatewayMcpServerRecord {
  const oauthConfig = parseStoredOAuthConfig(row.oauthConfig);
  let hasSharedCredential = false;
  if (row.authType === "API_KEY_SHARED") {
    hasSharedCredential = row.encryptedCredential !== null;
  } else if (row.authType === "OAUTH_SHARED") {
    hasSharedCredential =
      row.encryptedCredential !== null && Boolean(oauthConfig?.connectedAt);
  }

  return {
    id: row.id,
    organizationId: row.organizationId,
    name: row.name,
    url: row.url,
    authType: row.authType,
    authHeaderName: row.authHeaderName,
    authHeaderPrefix: row.authHeaderPrefix,
    oauthConfig,
    hasSharedCredential,
    disabledCapabilities: row.disabledCapabilities,
    createdBy: row.createdBy,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function toRecordWithCredentials(
  row: GatewayMcpServerRawRecord,
): GatewayMcpServerWithCredentialsRecord {
  return {
    ...toSafeRecord(row),
    encryptedCredential: row.encryptedCredential,
  };
}

function buildSearchWhere(
  organizationId: string,
  searchQuery?: string,
): Prisma.GatewayMcpServerWhereInput {
  return {
    organizationId,
    ...(searchQuery
      ? {
          OR: [
            {
              name: {
                contains: escapeSqlLikePattern(searchQuery),
                mode: "insensitive",
              },
            },
            {
              url: {
                contains: escapeSqlLikePattern(searchQuery),
                mode: "insensitive",
              },
            },
          ],
        }
      : {}),
  };
}
