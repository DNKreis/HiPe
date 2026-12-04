import { model, Schema } from 'mongoose';

// Application settings an administrator can change (key -> JSON value).
export interface AppSettingDocument {
  key: string;
  value: unknown;
  updatedBy: string;
}

const appSettingSchema = new Schema<AppSettingDocument>(
  {
    key: { type: String, required: true, unique: true },
    value: { type: Schema.Types.Mixed, default: null },
    updatedBy: { type: String, default: 'system' },
  },
  { timestamps: true }
);

export const AppSettingModel = model<AppSettingDocument>('AppSetting', appSettingSchema);
