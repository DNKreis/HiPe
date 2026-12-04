// IP versions a GeoIP list can hold (the ?family= of its URL).
export const FAMILIES = ['all', '4', '6'] as const;
export type FamilyChoice = (typeof FAMILIES)[number];
