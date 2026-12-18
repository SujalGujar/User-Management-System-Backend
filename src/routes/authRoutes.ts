import { Router, Request, Response, NextFunction } from 'express';
import { z } from 'zod';
import { supabaseAdmin } from '../config/supabase.js';
import { env } from '../config/env.js';
import { validate } from '../middleware/validate.js';
import { AppError } from '../utils/AppError.js';

const router = Router();

const loginSchema = z.object({
  email: z.string().trim().email(),
  password: z.string().min(1),
});

const cookieOptions = {
  httpOnly: true,
  secure: env.NODE_ENV === 'production',
  sameSite: 'lax' as const,
  path: '/api/auth',
  maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
};

// POST /api/auth/login
router.post(
  '/login',
  validate({ body: loginSchema }),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { email, password } = req.body as z.infer<typeof loginSchema>;
      const { data, error } = await supabaseAdmin.auth.signInWithPassword({ email, password });

      if (error || !data.session || !data.user) {
        throw new AppError(error?.message || 'Invalid login credentials', 401);
      }

      res.cookie('refresh_token', data.session.refresh_token, cookieOptions);
      res.json({
        success: true,
        data: {
          accessToken: data.session.access_token,
          user: {
            id: data.user.id,
            email: data.user.email ?? '',
            role: (data.user.app_metadata?.role as 'USER' | 'STAFF' | 'ADMIN') ?? 'USER',
            permissions: Array.isArray(data.user.app_metadata?.permissions)
              ? (data.user.app_metadata.permissions as string[])
              : [],
          },
        },
      });
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/auth/refresh
router.post('/refresh', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const refreshToken = req.cookies?.refresh_token;
    if (!refreshToken) {
      throw new AppError('No refresh token', 401);
    }

    const { data, error } = await supabaseAdmin.auth.refreshSession({
      refresh_token: refreshToken,
    });

    if (error || !data.session || !data.user) {
      res.clearCookie('refresh_token', { path: '/api/auth' });
      throw new AppError('Session expired', 401);
    }

    res.cookie('refresh_token', data.session.refresh_token, cookieOptions);
    res.json({
      success: true,
      data: {
        accessToken: data.session.access_token,
        user: {
          id: data.user.id,
          email: data.user.email ?? '',
          role: (data.user.app_metadata?.role as 'USER' | 'STAFF' | 'ADMIN') ?? 'USER',
          permissions: Array.isArray(data.user.app_metadata?.permissions)
            ? (data.user.app_metadata.permissions as string[])
            : [],
        },
      },
    });
  } catch (err) {
    next(err);
  }
});

// POST /api/auth/forgot-password
router.post(
  '/forgot-password',
  validate({ body: z.object({ email: z.string().trim().email() }) }),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { email } = req.body as { email: string };
      const { error } = await supabaseAdmin.auth.resetPasswordForEmail(email, {
        redirectTo: `${env.FRONTEND_URL}/reset-password`,
      });
      if (error) throw new AppError(error.message, 400);
      res.json({ success: true, message: 'Password reset link sent to your email.' });
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/auth/logout
router.post('/logout', (_req: Request, res: Response) => {
  res.clearCookie('refresh_token', { path: '/api/auth' });
  res.json({ success: true, message: 'Logged out' });
});

export default router;
