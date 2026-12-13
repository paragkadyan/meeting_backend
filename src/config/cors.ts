import { CorsOptions, CorsOptionsDelegate, CorsRequest } from 'cors';
import { CORS_ORIGINS, FRONTEND_ORIGIN } from './env';

/**
 * Browser origins allowed to call the API with credentials.
 *
 * - FRONTEND_ORIGIN (the main web app) is always allowed. It's also used for
 *   links in emails, so it stays a single URL.
 * - CORS_ORIGINS adds more, comma-separated: www/staging domains, the Vite
 *   dev server, Expo web (http://localhost:8081), etc.
 *
 * Native mobile apps don't send an Origin header and aren't subject to CORS,
 * so they need no entry here.
 *
 * Electron desktop (`file://`) sends Origin `null` / `file://`. Those origins
 * are allowed ONLY with `credentials: false` so browsers never attach or expose
 * httpOnly cookies to sandboxed iframes (`Origin: null`), while Electron uses
 * Bearer tokens and `X-Client-Platform: desktop`.
 */
const normalize = (origin: string) => origin.trim().replace(/\/+$/, '');

export const allowedOrigins = new Set(
  [FRONTEND_ORIGIN, ...(CORS_ORIGINS ?? '').split(',')]
    .filter((o): o is string => typeof o === 'string')
    .map(normalize)
    .filter((o) => o.length > 0 && o !== '*' && o !== 'null'),
);

/** No Origin header means a non-browser client (mobile app, server, curl). */
export const isOriginAllowed = (origin: string | undefined): boolean =>
  !origin || allowedOrigins.has(normalize(origin));

/** Packaged Electron shells load from `file://`, sending `Origin: null` or `file://`. */
export const isFileOrigin = (origin: string | undefined): boolean => {
  if (!origin) return false;
  const value = normalize(origin).toLowerCase();
  return value === 'null' || value === 'file:' || value === 'file://';
};

const resolveCorsOptions: CorsOptionsDelegate<CorsRequest> = (req, callback) => {
  const originHeader = req.headers.origin;
  const origin = Array.isArray(originHeader) ? originHeader[0] : originHeader;

  if (isOriginAllowed(origin)) {
    return callback(null, { origin: true, credentials: true });
  }

  if (isFileOrigin(origin)) {
    return callback(null, { origin: true, credentials: false });
  }

  return callback(null, { origin: false, credentials: false });
};

export const corsOptions: CorsOptionsDelegate<CorsRequest> = resolveCorsOptions;

/** Same policy for Socket.IO's HTTP handshake. */
export const socketCorsOptions: CorsOptions | CorsOptionsDelegate<CorsRequest> = resolveCorsOptions;
