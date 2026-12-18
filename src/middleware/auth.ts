import { Request, Response, NextFunction } from 'express';
import { supabaseAdmin } from '../config/supabase.js';
import { AppError } from '../utils/AppError.js';

export interface AuthenticatedRequest extends Request {
  user?: {
    id: string;
    email?: string;
    role: 'USER' | 'STAFF' | 'ADMIN';
    permissions: string[];
  };
}

export const requireAuth = async (
  req: AuthenticatedRequest,
  _res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader?.startsWith('Bearer ')) {
      throw new AppError('Missing or invalid Authorization header', 401);
    }

    const token = authHeader.slice(7);
    const { data, error } = await supabaseAdmin.auth.getUser(token);

    if (error || !data.user) {
      throw new AppError('Invalid or expired token', 401);
    }

    const role = (data.user.app_metadata?.role as 'USER' | 'STAFF' | 'ADMIN') ?? 'USER';
    const permissions = Array.isArray(data.user.app_metadata?.permissions)
      ? (data.user.app_metadata.permissions as string[])
      : [];

    req.user = {
      id: data.user.id,
      email: data.user.email,
      role,
      permissions,
    };

    next();
  } catch (err) {
    next(err);
  }
};

export const requireRole = (allowedRoles: Array<'USER' | 'STAFF' | 'ADMIN'>) => {
  return (req: AuthenticatedRequest, _res: Response, next: NextFunction): void => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      next(new AppError('Forbidden: insufficient permissions', 403));
      return;
    }
    next();
  };
};

export const requirePermission = (permission: string) => {
  return (req: AuthenticatedRequest, _res: Response, next: NextFunction): void => {
    if (req.user?.role === 'ADMIN') {
      next();
      return;
    }
    if (req.user?.permissions?.includes(permission)) {
      next();
      return;
    }
    next(new AppError('Forbidden: missing permission', 403));
  };
};
