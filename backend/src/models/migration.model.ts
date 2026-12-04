import { model, Schema } from 'mongoose';

// One document per data migration applied (migrations/index.ts).
export interface MigrationRecord {
  _id: string; // migration id, e.g. "001-ipv6-canonical-cidr"
  appliedAt: Date;
  durationMs: number;
  summary: string;
}

const migrationSchema = new Schema<MigrationRecord>(
  {
    _id: { type: String },
    appliedAt: { type: Date, required: true },
    durationMs: { type: Number, required: true },
    summary: { type: String, default: '' },
  },
  { versionKey: false }
);

export const MigrationModel = model<MigrationRecord>('Migration', migrationSchema);
