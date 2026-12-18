import { Router, Response, NextFunction } from 'express';
import crypto from 'node:crypto';
import { z } from 'zod';
import { prisma } from '../config/prisma.js';
import { supabaseAdmin } from '../config/supabase.js';
import { env } from '../config/env.js';
import { AuthenticatedRequest, requireAuth, requireRole, requirePermission } from '../middleware/auth.js';
import { validate } from '../middleware/validate.js';
import { recordAuditLog } from '../services/auditService.js';
import { AppError } from '../utils/AppError.js';

const router = Router();

const listUsersQuerySchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(50).default(10),
  search: z.string().trim().optional(),
  role: z.enum(['USER', 'ADMIN']).optional(),
});

const updateProfileSchema = z.object({
  name: z.string().trim().min(2).max(80).optional(),
  bio: z.string().trim().max(300).optional(),
  avatarUrl: z.string().url().optional(),
});

const updateRoleSchema = z.object({
  role: z.enum(['USER', 'ADMIN']),
  status: z.enum(['ACTIVE', 'SUSPENDED']).optional(),
});

const max100Words = (val?: string) =>
  !val || val.trim().split(/\s+/).filter(Boolean).length <= 100;

const createUserSchema = z.object({
  name: z.string().trim().min(3, 'Full Name must be at least 3 characters').max(80),
  email: z
    .string()
    .trim()
    .email('Invalid email format')
    .regex(/^[^\s@]+@[^\s@]+\.[a-zA-Z]{2,6}$/, 'Invalid email domain'),
  mobile: z
    .string()
    .trim()
    .regex(/^[789]\d{9}$/, 'Mobile must be 10 digits starting with 7, 8, or 9'),
  username: z.string().trim().min(3).max(40).optional().or(z.literal('')),
  accountType: z.enum(['PERSONAL', 'BUSINESS', 'ENTERPRISE']),
  role: z.enum(['USER', 'ADMIN']).default('USER'),
  avatarUrl: z.string().url().optional().or(z.literal('')),
  dob: z
    .string()
    .refine((val) => !val || val <= new Date().toISOString().split('T')[0], {
      message: 'Date of birth cannot be in the future',
    })
    .optional()
    .or(z.literal('')),
  gender: z.string().optional().or(z.literal('')),
  bio: z.string().trim().refine(max100Words, 'Bio must be 100 words or less').optional().or(z.literal('')),
  address: z.string().trim().refine(max100Words, 'Address must be 100 words or less').optional().or(z.literal('')),
  city: z.string().trim().max(80).optional().or(z.literal('')),
  state: z.string().trim().max(80).optional().or(z.literal('')),
  country: z.string().trim().max(80).optional().or(z.literal('')),
  pincode: z.string().trim().max(12).optional().or(z.literal('')),
});

// GET /api/users/me - Current authenticated user's profile
router.get('/me', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
  try {
    const user = await prisma.user.upsert({
      where: { id: req.user!.id },
      update: {},
      create: {
        id: req.user!.id,
        email: req.user!.email ?? '',
        name: req.user!.email?.split('@')[0] ?? 'User',
        role: req.user!.role,
      },
      select: {
        id: true,
        email: true,
        name: true,
        role: true,
        status: true,
        avatarUrl: true,
        bio: true,
        createdAt: true,
      },
    });

    res.set('Cache-Control', 'private, max-age=30');
    res.json({ success: true, data: user });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/users/me - Update own profile
router.patch(
  '/me',
  requireAuth,
  validate({ body: updateProfileSchema }),
  async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const updated = await prisma.user.upsert({
        where: { id: req.user!.id },
        update: req.body,
        create: {
          id: req.user!.id,
          email: req.user!.email ?? '',
          name: req.body.name ?? 'User',
          bio: req.body.bio,
          avatarUrl: req.body.avatarUrl,
          role: req.user!.role,
        },
        select: {
          id: true,
          email: true,
          name: true,
          role: true,
          status: true,
          avatarUrl: true,
          bio: true,
          updatedAt: true,
        },
      });

      await recordAuditLog({
        actorId: req.user!.id,
        action: 'PROFILE_UPDATED',
        targetId: req.user!.id,
        req,
      });

      res.json({ success: true, data: updated });
    } catch (err) {
      next(err);
    }
  }
);

const strongPasswordRegex = /^[A-Z](?=.*[!@#$%^&*(),.?":{}|<>]).{7,}$/;

// POST /api/users/me/reset-password - Logged-in user/staff resets their own password
router.post(
  '/me/reset-password',
  requireAuth,
  validate({
    body: z
      .object({
        password: z
          .string()
          .regex(
            strongPasswordRegex,
            'Password must be 8+ chars, start with a capital letter, and include 1 special character'
          ),
        confirmPassword: z.string().min(8),
      })
      .refine((d) => d.password === d.confirmPassword, {
        message: 'Passwords do not match',
        path: ['confirmPassword'],
      }),
  }),
  async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const { password } = req.body as { password: string };
      const { error } = await supabaseAdmin.auth.admin.updateUserById(req.user!.id, {
        password,
      });
      if (error) throw new AppError(error.message, 400);

      await recordAuditLog({
        actorId: req.user!.id,
        action: 'SELF_PASSWORD_RESET',
        targetId: req.user!.id,
        req,
      });

      res.json({ success: true, message: 'Password updated successfully' });
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/users/:id/reset-password - Admin resets a staff/user password
router.post(
  '/:id/reset-password',
  requireAuth,
  requireRole(['ADMIN']),
  validate({
    params: z.object({ id: z.string().uuid() }),
    body: z
      .object({
        password: z.string().min(6, 'Password must be at least 6 characters'),
        confirmPassword: z.string().min(6),
      })
      .refine((d) => d.password === d.confirmPassword, {
        message: 'Passwords do not match',
        path: ['confirmPassword'],
      }),
  }),
  async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const id = String(req.params.id);
      const { password } = req.body as { password: string };
      const { error } = await supabaseAdmin.auth.admin.updateUserById(id, { password });
      if (error) throw new AppError(error.message, 400);

      await recordAuditLog({
        actorId: req.user!.id,
        action: 'ADMIN_PASSWORD_RESET',
        targetId: id,
        req,
      });

      res.json({ success: true, message: 'Staff password updated successfully' });
    } catch (err) {
      next(err);
    }
  }
);

// GET /api/users/staff - List all staff members (Admin)
router.get(
  '/staff',
  requireAuth,
  requireRole(['ADMIN']),
  async (_req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const staff = await prisma.staff.findMany({
        orderBy: { createdAt: 'desc' },
        select: {
          id: true,
          email: true,
          name: true,
          permissions: true,
          status: true,
          avatarUrl: true,
          mobile: true,
          bio: true,
          createdAt: true,
        },
      });
      res.set('Cache-Control', 'no-store');
      res.json({ success: true, data: staff });
    } catch (err) {
      next(err);
    }
  }
);

// PATCH /api/users/staff/:id - Update staff details/permissions (Admin)
router.patch(
  '/staff/:id',
  requireAuth,
  requireRole(['ADMIN']),
  validate({
    params: z.object({ id: z.string().uuid() }),
    body: z.object({
      name: z.string().trim().min(2).max(80).optional(),
      permissions: z.array(z.string()).optional(),
      status: z.enum(['ACTIVE', 'SUSPENDED']).optional(),
    }),
  }),
  async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const id = String(req.params.id);
      const updated = await prisma.staff.update({
        where: { id },
        data: req.body,
        select: { id: true, email: true, name: true, permissions: true, status: true },
      });

      if (req.body.permissions) {
        await supabaseAdmin.auth.admin.updateUserById(id, {
          app_metadata: { role: 'STAFF', permissions: req.body.permissions },
        });
      }

      await recordAuditLog({
        actorId: req.user!.id,
        action: 'STAFF_UPDATED_BY_ADMIN',
        targetId: id,
        metadata: req.body,
        req,
      });

      res.json({ success: true, data: updated });
    } catch (err) {
      next(err);
    }
  }
);

// DELETE /api/users/staff/:id - Delete staff member (Admin)
router.delete(
  '/staff/:id',
  requireAuth,
  requireRole(['ADMIN']),
  validate({ params: z.object({ id: z.string().uuid() }) }),
  async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const id = String(req.params.id);
      await prisma.staff.delete({ where: { id } });
      await supabaseAdmin.auth.admin.deleteUser(id);

      await recordAuditLog({
        actorId: req.user!.id,
        action: 'STAFF_DELETED_BY_ADMIN',
        targetId: id,
        req,
      });

      res.json({ success: true, message: 'Staff deleted' });
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/users/invite-staff - Admin invites staff with permissions
router.post(
  '/invite-staff',
  requireAuth,
  requireRole(['ADMIN']),
  validate({
    body: z.object({
      name: z.string().trim().min(3, 'Staff name must be at least 3 characters').max(80),
      email: z
        .string()
        .trim()
        .email('Invalid email format')
        .regex(/^[^\s@]+@[^\s@]+\.[a-zA-Z]{2,6}$/, 'Invalid email domain'),
      permissions: z
        .array(z.string())
        .min(1, 'Select at least one permission'),
    }),
  }),
  async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const { name, email, permissions } = req.body as {
        name: string;
        email: string;
        permissions: string[];
      };

      const { data: inviteData, error: inviteError } =
        await supabaseAdmin.auth.admin.inviteUserByEmail(email, {
          redirectTo: `${env.FRONTEND_URL}/accept-invite`,
          data: { name },
        });

      if (inviteError || !inviteData.user) {
        throw new AppError(inviteError?.message || 'Failed to send invite', 400);
      }

      await supabaseAdmin.auth.admin.updateUserById(inviteData.user.id, {
        app_metadata: { role: 'STAFF', permissions },
      });

      const staff = await prisma.staff.upsert({
        where: { id: inviteData.user.id },
        update: { name, permissions },
        create: {
          id: inviteData.user.id,
          email,
          name,
          permissions,
        },
        select: {
          id: true,
          email: true,
          name: true,
          permissions: true,
          status: true,
          createdAt: true,
        },
      });

      await recordAuditLog({
        actorId: req.user!.id,
        action: 'STAFF_INVITED',
        targetId: staff.id,
        metadata: { email, permissions },
        req,
      });

      res.status(201).json({ success: true, data: staff });
    } catch (err) {
      next(err);
    }
  }
);

// GET /api/users - Paginated user list (Admin or Staff with users:read)
router.get(
  '/',
  requireAuth,
  requirePermission('users:read'),
  validate({ query: listUsersQuerySchema }),
  async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const { page, limit, search, role } = listUsersQuerySchema.parse(req.query);
      const skip = (page - 1) * limit;

      const where = {
        role: role ?? ('USER' as const),
        ...(search
          ? {
            OR: [
              { name: { contains: search, mode: 'insensitive' as const } },
              { email: { contains: search, mode: 'insensitive' as const } },
            ],
          }
          : {}),
      };

      const [users, total] = await Promise.all([
        prisma.user.findMany({
          where,
          skip,
          take: limit,
          orderBy: { createdAt: 'desc' },
          select: {
            id: true,
            email: true,
            name: true,
            role: true,
            status: true,
            avatarUrl: true,
            bio: true,
            mobile: true,
            username: true,
            accountType: true,
            dob: true,
            gender: true,
            address: true,
            city: true,
            state: true,
            country: true,
            pincode: true,
            createdAt: true,
          },
        }),
        prisma.user.count({ where }),
      ]);

      res.set('Cache-Control', 'no-store');
      res.json({
        success: true,
        data: users,
        meta: {
          total,
          page,
          limit,
          totalPages: Math.ceil(total / limit),
        },
      });
    } catch (err) {
      next(err);
    }
  }
);

// POST /api/users - Create a new user (Admin or Staff with users:create)
router.post(
  '/',
  requireAuth,
  requirePermission('users:create'),
  validate({ body: createUserSchema }),
  async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const {
        name,
        email,
        role,
        avatarUrl,
        mobile,
        username,
        accountType,
        dob,
        gender,
        bio,
        address,
        city,
        state,
        country,
        pincode,
      } = req.body as z.infer<typeof createUserSchema>;
      const tempPassword = crypto.randomUUID();

      const { data: authData, error: authError } = await supabaseAdmin.auth.admin.createUser({
        email,
        password: tempPassword,
        email_confirm: true,
        app_metadata: { role },
      });

      if (authError || !authData.user) {
        throw new AppError(authError?.message || 'Failed to create auth user', 400);
      }

      const created = await prisma.user.create({
        data: {
          id: authData.user.id,
          email,
          name,
          role,
          avatarUrl: avatarUrl || undefined,
          mobile: mobile || undefined,
          username: username || undefined,
          accountType: accountType || undefined,
          dob: dob || undefined,
          gender: gender || undefined,
          bio: bio || undefined,
          address: address || undefined,
          city: city || undefined,
          state: state || undefined,
          country: country || undefined,
          pincode: pincode || undefined,
        },
        select: {
          id: true,
          email: true,
          name: true,
          role: true,
          status: true,
          avatarUrl: true,
          mobile: true,
          username: true,
          accountType: true,
          dob: true,
          gender: true,
          bio: true,
          address: true,
          city: true,
          state: true,
          country: true,
          pincode: true,
          createdAt: true,
        },
      });

      await recordAuditLog({
        actorId: req.user!.id,
        action: 'USER_CREATED_BY_ADMIN',
        targetId: created.id,
        metadata: { email, role },
        req,
      });

      res.status(201).json({ success: true, data: created });
    } catch (err) {
      next(err);
    }
  }
);

const adminUpdateUserSchema = z.object({
  name: z.string().trim().min(3).max(80).optional(),
  email: z
    .string()
    .trim()
    .email('Invalid email format')
    .regex(/^[^\s@]+@[^\s@]+\.[a-zA-Z]{2,6}$/, 'Invalid email domain')
    .optional(),
  mobile: z
    .string()
    .trim()
    .regex(/^[789]\d{9}$/, 'Mobile must be 10 digits starting with 7, 8, or 9')
    .optional()
    .or(z.literal('')),
  username: z.string().trim().max(40).optional().or(z.literal('')),
  accountType: z.enum(['PERSONAL', 'BUSINESS', 'ENTERPRISE']).optional(),
  dob: z
    .string()
    .refine((val) => !val || val <= new Date().toISOString().split('T')[0], {
      message: 'Date of birth cannot be in the future',
    })
    .optional()
    .or(z.literal('')),
  gender: z.string().optional().or(z.literal('')),
  bio: z.string().trim().refine(max100Words, 'Bio must be 100 words or less').optional().or(z.literal('')),
  role: z.enum(['USER', 'STAFF', 'ADMIN']).optional(),
  permissions: z.array(z.string()).optional(),
  status: z.enum(['ACTIVE', 'SUSPENDED']).optional(),
  avatarUrl: z.string().url().optional().or(z.literal('')),
  address: z.string().trim().refine(max100Words, 'Address must be 100 words or less').optional().or(z.literal('')),
  city: z.string().trim().max(80).optional().or(z.literal('')),
  state: z.string().trim().max(80).optional().or(z.literal('')),
  country: z.string().trim().max(80).optional().or(z.literal('')),
  pincode: z.string().trim().max(12).optional().or(z.literal('')),
});

// PATCH /api/users/:id - Update user details (Admin or Staff with users:edit)
router.patch(
  '/:id',
  requireAuth,
  requirePermission('users:edit'),
  validate({
    params: z.object({ id: z.string().uuid() }),
    body: adminUpdateUserSchema,
  }),
  async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const id = String(req.params.id);
      const updated = await prisma.user.update({
        where: { id },
        data: req.body,
        select: {
          id: true,
          email: true,
          name: true,
          bio: true,
          role: true,
          status: true,
          avatarUrl: true,
          createdAt: true,
        },
      });

      if (req.body.role || req.body.email || req.body.permissions) {
        await supabaseAdmin.auth.admin.updateUserById(id, {
          ...(req.body.email ? { email: req.body.email, email_confirm: true } : {}),
          app_metadata: {
            ...(req.body.role ? { role: req.body.role } : {}),
            ...(req.body.permissions ? { permissions: req.body.permissions } : {}),
          },
        });
      }

      await recordAuditLog({
        actorId: req.user!.id,
        action: 'USER_UPDATED_BY_ADMIN',
        targetId: id,
        metadata: req.body,
        req,
      });

      res.json({ success: true, data: updated });
    } catch (err) {
      next(err);
    }
  }
);

// DELETE /api/users/:id - Delete user (Admin or Staff with users:delete)
router.delete(
  '/:id',
  requireAuth,
  requirePermission('users:delete'),
  validate({ params: z.object({ id: z.string().uuid() }) }),
  async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const id = String(req.params.id);
      if (id === req.user!.id) {
        throw new AppError('You cannot delete your own admin account', 400);
      }
      await prisma.user.delete({ where: { id } });
      await supabaseAdmin.auth.admin.deleteUser(id);

      await recordAuditLog({
        actorId: req.user!.id,
        action: 'USER_DELETED_BY_ADMIN',
        targetId: id,
        req,
      });

      res.json({ success: true, message: 'User deleted' });
    } catch (err) {
      next(err);
    }
  }
);

// PATCH /api/users/:id/role - Update user role/status (Admin)
router.patch(
  '/:id/role',
  requireAuth,
  requireRole(['ADMIN']),
  validate({
    params: z.object({ id: z.string().uuid() }),
    body: updateRoleSchema,
  }),
  async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const id = String(req.params.id);
      const updated = await prisma.user.update({
        where: { id },
        data: req.body,
        select: { id: true, email: true, name: true, role: true, status: true },
      });

      await recordAuditLog({
        actorId: req.user!.id,
        action: 'USER_ROLE_OR_STATUS_CHANGED',
        targetId: id,
        metadata: req.body,
        req,
      });

      res.json({ success: true, data: updated });
    } catch (err) {
      next(err);
    }
  }
);

export default router;
