import { ForbiddenError, InvalidRequestError } from "@langfuse/shared";
import { prisma } from "@langfuse/shared/src/db";
import { logger } from "@langfuse/shared/src/server";
import type { NextApiRequest, NextApiResponse } from "next";

import {
  GATEWAY_MCP_OAUTH_COOKIE_NAME,
  GatewayMcpOAuthService,
} from "@/src/features/ai-gateway/server/mcp/servers/gatewayMcpOAuthService";
import { getServerAuthSession } from "@/src/server/auth";
import { getSafeRedirectPath } from "@/src/utils/redirect";

export default async function handler(
  req: NextApiRequest,
  res: NextApiResponse,
) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    res.status(405).json({ error: "Method not allowed" });
    return;
  }

  res.setHeader("Cache-Control", "no-store");

  const callbackUrl = new URL(GatewayMcpOAuthService.getCallbackUrl());
  const clearCookieParts = [
    `${GATEWAY_MCP_OAUTH_COOKIE_NAME}=`,
    "HttpOnly",
    "SameSite=Lax",
    `Path=${callbackUrl.pathname}`,
    "Max-Age=0",
    ...(callbackUrl.protocol === "https:" ? ["Secure"] : []),
  ];
  res.setHeader("Set-Cookie", clearCookieParts.join("; "));

  const session = await getServerAuthSession({ req, res });
  if (!session?.user) {
    res.status(401).json({ error: "Authentication required" });
    return;
  }

  const browserNonce = readCookie(
    req.headers.cookie,
    GATEWAY_MCP_OAUTH_COOKIE_NAME,
  );
  const stateParam = firstQueryParam(req.query.state);
  const codeParam = firstQueryParam(req.query.code);
  const errorParam = firstQueryParam(req.query.error);
  const issParam = firstQueryParam(req.query.iss);

  try {
    const { redirectPath } = await new GatewayMcpOAuthService(
      prisma,
    ).completeCallback({
      stateParam,
      codeParam,
      errorParam,
      issParam,
      browserNonce,
      session: { ...session, user: session.user, orgId: "" },
    });

    res.redirect(302, getSafeRedirectPath(redirectPath));
  } catch (error) {
    if (error instanceof ForbiddenError) {
      res.status(403).json({ error: error.message });
      return;
    }
    if (error instanceof InvalidRequestError) {
      res.status(400).json({ error: error.message });
      return;
    }
    logger.error("MCP OAuth callback failed unexpectedly", {
      errorName: error instanceof Error ? error.name : "UnknownError",
    });
    res.status(500).json({ error: "OAuth callback failed" });
  }
}

function firstQueryParam(value: string | string[] | undefined): string | null {
  if (typeof value === "string" && value.length > 0) {
    return value;
  }
  return null;
}

function readCookie(
  cookieHeader: string | undefined,
  name: string,
): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const separatorIndex = part.indexOf("=");
    if (separatorIndex === -1) continue;
    const key = part.slice(0, separatorIndex).trim();
    if (key !== name) continue;
    const rawValue = part.slice(separatorIndex + 1).trim();
    try {
      return decodeURIComponent(rawValue);
    } catch {
      return null;
    }
  }
  return null;
}
