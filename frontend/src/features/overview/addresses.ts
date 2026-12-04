// Address counts of the overview cards. IPv6 counts reach 2^128: shown in /64 blocks (the usual unit of an IPv6
// network), with the exact size in scientific notation for the tooltip.

const BLOCK_64 = 2n ** 64n;
const SUPERSCRIPT = '⁰¹²³⁴⁵⁶⁷⁸⁹';

// "5.53 × 10¹⁹"; values below a million are written in full.
export function formatScientific(value: bigint, language: string): string {
  if (value < 1_000_000n) return value.toLocaleString(language);
  const digits = value.toString();
  const exponent = digits.length - 1;
  const mantissa = Number(`${digits[0]}.${digits.slice(1, 4)}`);
  const power = [...String(exponent)].map((d) => SUPERSCRIPT[Number(d)]).join('');
  return `${mantissa.toLocaleString(language, { maximumFractionDigits: 2 })} × 10${power}`;
}

export type Ipv6Amount = { unit: 'addresses'; value: string } | { unit: 'blocks'; value: string };

// Below one /64: the exact number of addresses. From one /64: the number of /64 blocks (two decimals at most).
export function ipv6Amount(addresses: bigint, language: string): Ipv6Amount {
  if (addresses < BLOCK_64) return { unit: 'addresses', value: addresses.toLocaleString(language) };
  const whole = addresses / BLOCK_64;
  if (whole >= 1_000_000n) return { unit: 'blocks', value: formatScientific(whole, language) };
  const blocks = Number(whole) + Number(addresses % BLOCK_64) / 2 ** 64;
  return { unit: 'blocks', value: blocks.toLocaleString(language, { maximumFractionDigits: 2 }) };
}
