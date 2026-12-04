import { AppSettingModel } from '../models/appSetting.model.ts';
import type { Migration } from './index.ts';

// The private hosts allowed for outgoing connections were a CrowdSec setting; threat feeds use them too, so they
// became the network.allowedPrivateHosts setting.
export const allowedPrivateHostsSetting: Migration = {
  id: '004-allowed-private-hosts-setting',
  async up() {
    const old = await AppSettingModel.findOne({ key: 'crowdsec.allowedPrivateHosts' }).lean();
    if (!old) return 'nothing to move';
    const exists = await AppSettingModel.exists({ key: 'network.allowedPrivateHosts' });
    if (!exists) {
      await AppSettingModel.create({ key: 'network.allowedPrivateHosts', value: old.value, updatedBy: old.updatedBy });
    }
    await AppSettingModel.deleteOne({ key: 'crowdsec.allowedPrivateHosts' });
    return `${Array.isArray(old.value) ? old.value.length : 0} allowed private hosts moved`;
  },
};
