import { NextFunction, Request, Response } from "express";
import { verifyAccessToken } from "../../utils/jwt";
import { apiError } from "../../utils/apiError";
import { getBearerToken, usesTokenSession } from "../../utils/session";

export function mediaAuthMiddleware(req: Request, _res: Response, next: NextFunction) {
  const bearerToken = getBearerToken(req);
  const cookieToken = req.cookies?.accessToken as string | undefined;

  if (usesTokenSession(req)) {
    if (!bearerToken) {
      throw new apiError(401, "Unauthorized: no access token");
    }
    const payload = verifyAccessToken(bearerToken);
    req.user = { id: payload.userId };
    return next();
  }

  if (!bearerToken && !cookieToken) {
    throw new apiError(401, "Unauthorized: no access token");
  }

  if (bearerToken) {
    try {
      const payload = verifyAccessToken(bearerToken);
      req.user = { id: payload.userId };
      return next();
    } catch (error) {
      if (!cookieToken) {
        throw error;
      }
    }
  }

  const payload = verifyAccessToken(cookieToken!);
  req.user = { id: payload.userId };
  next();
}
