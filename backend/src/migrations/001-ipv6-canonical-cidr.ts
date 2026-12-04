import { parseToCidr } from '@hipe/shared/utils/ipUtils.ts';
import { IpEntryModel } from '../models/ip.model.ts';
import type { Migration } from './index.ts';

// IPv6 CIDRs used to be stored in expanded form ("2001:db8:0:0:0:0:0:1/128"); they are now stored in the RFC 5952
// canonical form ("2001:db8::1/128"), which prefix search and every new write use. Bounds (ipStart / ipEnd) do not
// change. Two stored strings cannot map to the same canonical form: they would have been the same CIDR already.
export const ipv6CanonicalCidr: Migration = {
  id: '001-ipv6-canonical-cidr',
  async up() {
    const entries = await IpEntryModel.find({ version: 6 }).select('cidr').lean();
    const operations = entries
      .map((e) => ({ id: e._id, from: e.cidr, to: parseToCidr(e.cidr).cidr }))
      .filter((e) => e.from !== e.to)
      .map((e) => ({ updateOne: { filter: { _id: e.id }, update: { $set: { cidr: e.to } } } }));
    if (operations.length > 0) await IpEntryModel.bulkWrite(operations, { ordered: false });
    return `${operations.length} of ${entries.length} IPv6 entries rewritten`;
  },
};
