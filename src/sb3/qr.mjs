// QR input is a single text descriptor. The protocol validates its contents.
export const isSb3Qr = value => typeof value === 'string' && /^SB3:01:[A-Za-z0-9_-]+$/.test(value);
