const assert = require("node:assert/strict");
const Module = require("node:module");
const path = require("node:path");
const { test } = require("node:test");

require("../dist/src/config/env.js");
process.env.JWT_ACCESS_SECRET = process.env.JWT_ACCESS_SECRET || "access-secret-for-tests-only";

let adminRecord = null;
const originalLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (parent && path.basename(parent.filename) === "adminAuth.middleware.js" && request === "../db/post") {
    return {
      prisma: {
        admin: {
          findUnique: async () => adminRecord,
        },
      },
    };
  }
  return originalLoad.call(this, request, parent, isMain);
};

const { signAccessToken } = require("../dist/src/utils/jwt.js");
const { mediaAuthMiddleware } = require("../dist/src/media/middleware/mediaAuth.middleware.js");
const { adminAuthMiddleware } = require("../dist/src/middleware/adminAuth.middleware.js");

test("mediaAuthMiddleware falls back to valid web cookie when Bearer token is stale, and enforces Bearer for desktop/mobile", () => {
  const validToken = signAccessToken({ userId: "web-user-1" });

  const webReq = {
    headers: { authorization: "Bearer invalid.jwt.token" },
    header: (name) => (name.toLowerCase() === "authorization" ? "Bearer invalid.jwt.token" : undefined),
    cookies: { accessToken: validToken },
  };
  let nextCalled = false;
  mediaAuthMiddleware(webReq, {}, () => {
    nextCalled = true;
  });
  assert.equal(nextCalled, true);
  assert.deepEqual(webReq.user, { id: "web-user-1" });

  const desktopReq = {
    headers: {
      "x-client-platform": "desktop",
      authorization: "Bearer invalid.jwt.token",
    },
    header: (name) => (name.toLowerCase() === "authorization" ? "Bearer invalid.jwt.token" : undefined),
    cookies: { accessToken: validToken },
  };
  assert.throws(() => mediaAuthMiddleware(desktopReq, {}, () => {}), { statusCode: 401 });
});

test("adminAuthMiddleware rejects non-admin user tokens and accepts admin tokens", async () => {
  const userToken = signAccessToken({ userId: "regular-user-1" });
  adminRecord = null;

  const userReq = {
    headers: {},
    cookies: { accessToken: userToken },
  };

  await assert.rejects(
    () =>
      new Promise((resolve, reject) => {
        adminAuthMiddleware(userReq, {}, (err) => (err ? reject(err) : resolve()));
      }),
    { statusCode: 403 }
  );

  adminRecord = { id: "admin-1" };
  const adminToken = signAccessToken({ userId: "admin-1" });
  const adminReq = {
    headers: {},
    cookies: { accessToken: adminToken },
  };

  await new Promise((resolve, reject) => {
    adminAuthMiddleware(adminReq, {}, (err) => (err ? reject(err) : resolve()));
  });
  assert.deepEqual(adminReq.user, { id: "admin-1" });
});
