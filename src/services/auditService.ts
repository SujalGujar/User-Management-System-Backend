import { Request } from 'express';
import { prisma } from '../config/prisma.js';

interface AuditInput {
  actorId?: string;
  action: string;
  targetId?: string;
  metadata?: Record<string, unknown>;
  req?: Request;
}

export const recordAuditLog = async ({
  actorId,
  action,
  targetId,
  metadata,
  req,
}: AuditInput): Promise<void> => {
  try {
    await prisma.auditLog.create({
      data: {
        actorId,
        action,
        targetId,
        ipAddress: req?.ip ?? null,
        userAgent: req?.get('user-agent') ?? null,
        metadata: metadata ? (metadata as object) : undefined,
      },
    });
  } catch (error) {
    // Audit logging should not crash the main request flow, but should be logged
    console.error('Failed to write audit log:', error);
  }
};
