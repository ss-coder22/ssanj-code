import crypto from 'node:crypto';

export function computeWebhookDigest(rawBody, secret) {
  return crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
}
