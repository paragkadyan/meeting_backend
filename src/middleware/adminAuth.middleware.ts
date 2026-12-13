import { Request, Response, NextFunction } from 'express';
import { prisma } from '../db/post';
import { apiError } from '../utils/apiError';
import { asyncHandler } from '../utils/asyncHandler';
import { authMiddleware } from './auth.middleware';

export const adminAuthMiddleware = asyncHandler(async (req: Request, res: Response, next: NextFunction) => {
  await new Promise<void>((resolve, reject) => {
    authMiddleware(req, res, (err?: unknown) => (err ? reject(err) : resolve()));
  });

  const adminId = req.user?.id;
  if (!adminId) {
    throw new apiError(401, 'unauthorized');
  }

  const admin = await prisma.admin.findUnique({
    where: { id: adminId },
    select: { id: true },
  });

  if (!admin) {
    throw new apiError(403, 'Forbidden: admin access required');
  }

  next();
});
