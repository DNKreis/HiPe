import { z } from 'zod';
import { PERMISSIONS, ROLES, USER_SOURCES } from '../constants.ts';

// People: accounts, sign-in, session.

export const MIN_PASSWORD_LENGTH = 12;
// argon2 accepts longer inputs, but nobody types more; the cap bounds the hashing work an attacker can request.
export const MAX_PASSWORD_LENGTH = 256;

export const roleSchema = z.enum(ROLES).meta({ id: 'Role' });
export const userSourceSchema = z.enum(USER_SOURCES).meta({ id: 'UserSource' });

// Lower-cased, so that "Alice" and "alice" are the same account.
export const usernameSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(1)
  .max(64)
  .regex(/^[a-z0-9._@-]+$/, 'Letters, digits and . _ @ - only')
  .meta({ example: 'alice' });

export const passwordSchema = z
  .string()
  .min(MIN_PASSWORD_LENGTH, `At least ${MIN_PASSWORD_LENGTH} characters`)
  .max(MAX_PASSWORD_LENGTH);

export const userSchema = z
  .object({
    _id: z.string(),
    username: z.string(),
    displayName: z.string(),
    role: roleSchema,
    source: userSourceSchema,
    disabled: z.boolean(),
    createdAt: z.string(),
    createdBy: z.string(),
    lastLoginAt: z.string().nullable(),
  })
  .meta({ id: 'User' });
export type User = z.infer<typeof userSchema>;

// The caller, as the UI needs it.
export const sessionInfoSchema = z
  .object({
    user: userSchema.nullable().meta({ description: 'null when authenticated by an API credential or the root key' }),
    actor: z.string(),
    permissions: z.array(z.enum(PERMISSIONS)),
  })
  .meta({ id: 'SessionInfo' });
export type SessionInfo = z.infer<typeof sessionInfoSchema>;

export const authStatusSchema = z
  .object({
    setupRequired: z.boolean().meta({ description: 'No account exists yet: the first administrator must be created' }),
    methods: z.object({ local: z.boolean(), oidc: z.boolean(), proxy: z.boolean() }),
    oidcLabel: z.string().nullable().meta({ description: 'Name of the identity provider, for the sign-in button' }),
  })
  .meta({ id: 'AuthStatus' });
export type AuthStatus = z.infer<typeof authStatusSchema>;

export const loginBodySchema = z.object({
  username: usernameSchema,
  password: z.string().min(1).max(MAX_PASSWORD_LENGTH),
});

export const setupBodySchema = z.object({
  setupCode: z.string().min(1).max(200).meta({ description: 'One-time code written to the server logs at startup' }),
  username: usernameSchema,
  password: passwordSchema,
  addThreatFeeds: z
    .boolean()
    .default(false)
    .meta({ description: 'Also add every source of the threat feed catalog (can be changed afterwards)' }),
});

export const changePasswordBodySchema = z.object({
  currentPassword: z.string().min(1).max(MAX_PASSWORD_LENGTH),
  newPassword: passwordSchema,
});

export const createUserBodySchema = z.object({
  username: usernameSchema,
  displayName: z.string().trim().max(100).default(''),
  role: roleSchema,
  password: passwordSchema,
});

export const updateUserBodySchema = z
  .object({
    displayName: z.string().trim().max(100),
    role: roleSchema,
    disabled: z.boolean(),
    password: passwordSchema.meta({ description: 'Sets a new password (local accounts); signs the user out' }),
  })
  .partial()
  .refine((body) => Object.keys(body).length > 0, 'Nothing to change');
