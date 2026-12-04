import { ROLES, type Role, USER_SOURCES, type UserSource } from '@hipe/shared/constants.ts';
import { type HydratedDocument, model, Schema } from 'mongoose';

// A person. Local accounts have a password hash (argon2id, PHC string); accounts from an identity provider or a
// reverse proxy have none.
export interface UserRecord {
  username: string; // lower-case, unique
  displayName: string;
  passwordHash: string | null;
  role: Role;
  source: UserSource;
  disabled: boolean;
  // Sessions opened before this instant are no longer valid (password change, account disabled, sign-out
  // everywhere).
  sessionsValidAfter: Date;
  createdAt: Date;
  createdBy: string;
  lastLoginAt: Date | null;
}

export type UserDocument = HydratedDocument<UserRecord>;

const userSchema = new Schema<UserRecord>(
  {
    username: { type: String, required: true, unique: true, lowercase: true, trim: true },
    displayName: { type: String, default: '' },
    passwordHash: { type: String, default: null },
    role: { type: String, enum: [...ROLES], required: true },
    source: { type: String, enum: [...USER_SOURCES], required: true },
    disabled: { type: Boolean, default: false },
    sessionsValidAfter: { type: Date, default: () => new Date(0) },
    createdBy: { type: String, required: true },
    lastLoginAt: { type: Date, default: null },
  },
  { timestamps: { createdAt: true, updatedAt: false }, versionKey: false }
);

export const UserModel = model<UserRecord>('User', userSchema);
