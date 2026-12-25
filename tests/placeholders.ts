/**
 * The text with each placeholder cut to a mark. A placeholder ends with random hex digits, which now and then spell a
 * short value such as "db1" or "5432": a test that looks for one reads the text around the placeholders.
 */
export const withoutPlaceholders = (text: string): string => text.replaceAll(/SECRETGATE_[0-9a-f]{12,16}/g, "SECRETGATE_*");
