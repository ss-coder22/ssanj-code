# Gate 8 Cutover Guide — `ss-coder22/orbzz` Pilot Intake CORS & `v3.5.0` Sync

> **Status:** Patch Mode (private repo `ss-coder22/orbzz`, branch `rc/heavy-checks`, returned HTTP `403 Write access to repository not granted` from this environment).
> Apply the exact drop-in helper below in your local `orbzz` checkout (do **not** modify `evals/ssanj-reliability/manifest-100/manifest.v1.json`, `apps/api/src/modules/ai/routes.ts`, or `packages/crypto/src/client.ts`).

## 1. Drop-In Helper (`scripts/orbzz-pilot-cors-helper.mjs`)

Copy [`scripts/orbzz-pilot-cors-helper.mjs`](../../scripts/orbzz-pilot-cors-helper.mjs) into `ss-coder22/orbzz` (for example `apps/web/public/_worker.js/pilot-cors.js` or inline the two functions):

```js
export const ALLOWED_EXACT_ORIGINS = Object.freeze([
  'https://orbzz.tech',
  'https://www.orbzz.tech',
  'https://ss-coder22.github.io',
  'http://127.0.0.1:4173',
  'http://localhost:4173',
]);
export const PAGES_DEV_ORIGIN_RE = /^https:\/\/[a-z0-9-]+\.pages\.dev$/;

export function isAllowedPilotOrigin(origin) {
  const value = String(origin || '').trim();
  if (!value) return false;
  return ALLOWED_EXACT_ORIGINS.includes(value) || PAGES_DEV_ORIGIN_RE.test(value);
}

export function getPilotCorsHeaders(requestOrOrigin) {
  const origin =
    typeof requestOrOrigin === 'string'
      ? requestOrOrigin.trim()
      : String(requestOrOrigin?.headers?.get?.('origin') ?? requestOrOrigin?.headers?.origin ?? '').trim();
  if (!isAllowedPilotOrigin(origin)) return { Vary: 'Origin' };
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin',
  };
}
```

## 2. Files to Update in `ss-coder22/orbzz`

Create branch `feat/ssanj-v3.5.0-cors` from `rc/heavy-checks`:

```bash
git checkout rc/heavy-checks
git pull origin rc/heavy-checks
git checkout -b feat/ssanj-v3.5.0-cors
```

### A. `apps/web/public/_worker.js/pilot.js` & `apps/web/public/_worker.js/router.js`
- On `OPTIONS /v1/pilot/request`: return `handlePilotOptionsPreflight(request)` (`204` for allowed origins, `403` for disallowed origins).
- On `POST /v1/pilot/request`: spread `...getPilotCorsHeaders(request)` into **every** JSON response (200, 400, 429, 500) so browsers never mask validation errors as CORS failures.

### B. `functions/v1/pilot/request.ts`
```ts
import { getPilotCorsHeaders, handlePilotOptionsPreflight } from '../../path/to/pilot-cors.js';

export const onRequestOptions: PagesFunction = ({ request }) =>
  handlePilotOptionsPreflight(request);

// Inside onRequestPost: include ...getPilotCorsHeaders(request) on every returned Response.
```

### C. `apps/api/src/modules/pilot/routes.ts` (Fastify)
```ts
app.options('/v1/pilot/request', async (request, reply) => {
  const cors = getPilotCorsHeaders(request);
  if (!cors['Access-Control-Allow-Origin']) {
    return reply.code(403).headers(cors).send({ ok: false, error: 'origin_not_allowed' });
  }
  return reply.code(204).headers(cors).send();
});

// Inside POST /v1/pilot/request:
//   reply.headers(getPilotCorsHeaders(request))
```

### D. Optional UI Sync (`apps/web/src/screens/cli/CliLandingScreen.tsx` & `apps/ssanj-site/`)
- Update version label to `v3.5.0`.
- Highlight `ssanj wrap -- claude | opencode | codex`, `ssanj kill <run-id>`, Host Credential Broker, Ed25519 `@ssanj/verify`, and both Layer 1 (`24/24`) + Layer 2 (`hard-github-20`) benchmarks.
- Copy the static site from `ssanj-code/docs/{index,docs,security,pricing}.html`, `styles.css`, `app.js`, and `assets/` into `apps/ssanj-site/`.

## 3. Build, Verify & Commit in `orbzz`

```bash
pnpm --filter @orbzz/web exec tsc --noEmit
pnpm --filter @orbzz/web build
git add apps/web/public/_worker.js/pilot.js apps/web/public/_worker.js/router.js \
        functions/v1/pilot/request.ts apps/api/src/modules/pilot/routes.ts
git commit -m "feat(pilot): allow GitHub Pages and *.pages.dev CORS for SSANJ v3.5.0"
git push -u origin feat/ssanj-v3.5.0-cors
```

## 4. Live Verification Commands (After Deploy)

```bash
# 1. Verify OPTIONS preflight returns HTTP 204 + Access-Control-Allow-Origin echoed
curl -i -X OPTIONS \
  -H "Origin: https://ss-coder22.github.io" \
  -H "Access-Control-Request-Method: POST" \
  -H "Access-Control-Request-Headers: Content-Type" \
  https://orbzz.tech/v1/pilot/request

# 2. Verify Cloudflare Pages preview origin matches *.pages.dev
curl -i -X OPTIONS \
  -H "Origin: https://ssanj-preview.pages.dev" \
  -H "Access-Control-Request-Method: POST" \
  https://orbzz.tech/v1/pilot/request

# 3. Verify disallowed origin is rejected (no Access-Control-Allow-Origin header)
curl -i -X OPTIONS \
  -H "Origin: https://evil.example" \
  -H "Access-Control-Request-Method: POST" \
  https://orbzz.tech/v1/pilot/request

# 4. Verify live POST submission succeeds with JSON receipt
curl -i -X POST \
  -H "Origin: https://ss-coder22.github.io" \
  -H "Content-Type: application/json" \
  -d '{"name":"CORS Smoke Test","email":"ssanjcode@gmail.com","company":"SSANJ","team_size":"1-5","platform":"Linux","tier":"Local Trial","goal":"CORS verification","website":""}' \
  https://orbzz.tech/v1/pilot/request
```

## 5. Graceful Fallback Behavior (`docs/app.js`)

While `orbzz` CORS is not yet deployed, `docs/pricing.html#pilot` never hangs on a spinner:
- Uses an `AbortController` timeout on `fetch(PILOT_API_URL)`.
- Immediately catches network/CORS/HTTP errors, saves a local draft, and displays both the downloadable JSON payload and a pre-filled `mailto:ssanjcode@gmail.com` button.
