const assert = require("node:assert/strict");
const { test } = require("node:test");

// Load env defaults first so dotenv doesn't override test-only JWT secrets when missing.
const env = require("../dist/src/config/env.js");
process.env.JWT_ACCESS_SECRET = process.env.JWT_ACCESS_SECRET || "access-secret-for-tests-only";
process.env.JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || "refresh-secret-for-tests-only";
process.env.ACCESS_TOKEN_EXPIRES_IN = process.env.ACCESS_TOKEN_EXPIRES_IN || "15m";
process.env.REFRESH_TOKEN_EXPIRES_IN = process.env.REFRESH_TOKEN_EXPIRES_IN || "7d";

const { allowedOrigins, corsOptions, isFileOrigin, isOriginAllowed } = require("../dist/src/config/cors.js");
const { deliverSession, getRefreshTokenFromRequest, usesTokenSession } = require("../dist/src/utils/session.js");
const { signAccessToken, signRefreshToken } = require("../dist/src/utils/jwt.js");
const { authMiddleware } = require("../dist/src/middleware/auth.middleware.js");

function resolveCors(origin) {
  return new Promise((resolve, reject) => {
    corsOptions({ headers: origin === undefined ? {} : { origin } }, (err, options) =>
      err ? reject(err) : resolve(options)
    );
  });
}

test("CORS keeps web origins credentialed, allows file:// origins without credentials, and blocks untrusted origins", async () => {
  const configuredWebOrigin = Array.from(allowedOrigins)[0] || env.FRONTEND_ORIGIN;
  assert.ok(configuredWebOrigin, "Expected at least one configured web origin for CORS test");

  assert.equal(isOriginAllowed(configuredWebOrigin), true);
  assert.equal(isOriginAllowed("null"), false);
  assert.equal(isFileOrigin("null"), true);
  assert.equal(isFileOrigin("file://"), true);

  assert.deepEqual(await resolveCors(configuredWebOrigin), { origin: true, credentials: true });
  assert.deepEqual(await resolveCors(undefined), { origin: true, credentials: true });
  assert.deepEqual(await resolveCors("null"), { origin: true, credentials: false });
  assert.deepEqual(await resolveCors("file://"), { origin: true, credentials: false });
  assert.deepEqual(await resolveCors("https://evil.example"), { origin: false, credentials: false });
});

test("session helpers deliver body tokens for desktop/mobile and cookies for web", () => {
  const cookiesSet = [];
  const fakeRes = {
    cookie: (name, value, opts) => cookiesSet.push({ name, value, opts }),
  };

  const accessToken = signAccessToken({ userId: "user-1" });
  const refreshToken = signRefreshToken({ userId: "user-1", jti: "jti-1" });

  const webReq = { headers: {}, cookies: { refreshToken: "web-refresh" }, body: { refreshToken: "ignored" } };
  assert.equal(usesTokenSession(webReq), false);
  assert.deepEqual(deliverSession(webReq, fakeRes, { accessToken, refreshToken }), {});
  assert.equal(cookiesSet.length, 2);
  assert.equal(getRefreshTokenFromRequest(webReq), "web-refresh");

  cookiesSet.length = 0;
  const desktopReq = {
    headers: { "x-client-platform": "desktop" },
    cookies: { refreshToken: "ignored" },
    body: { refreshToken: "desktop-refresh" },
  };
  assert.equal(usesTokenSession(desktopReq), true);
  assert.deepEqual(deliverSession(desktopReq, fakeRes, { accessToken, refreshToken }), {
    refreshToken,
  });
  assert.equal(cookiesSet.length, 0);
  assert.equal(getRefreshTokenFromRequest(desktopReq), "desktop-refresh");
});

test("authMiddleware authenticates desktop requests via Bearer token without cookies", async () => {
  const token = signAccessToken({ userId: "desktop-user-1" });
  const req = {
    headers: {
      "x-client-platform": "desktop",
      authorization: `Bearer ${token}`,
    },
    cookies: {},
  };

  await new Promise((resolve, reject) => {
    authMiddleware(req, {}, (err) => (err ? reject(err) : resolve()));
  });

  assert.deepEqual(req.user, { id: "desktop-user-1" });
});
