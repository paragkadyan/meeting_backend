const assert = require("node:assert/strict");
const { test } = require("node:test");

const {
  isBlockedFile,
  resolveMediaFolder,
  resolveMimeType,
  validateMimeType,
  validateUploadSize,
} = require("../dist/src/media/utils/fileType.js");
const { buildContentDispositionFileName } = require("../dist/src/media/services/storage.service.js");

test("allows common and important document, archive, data, code, and media files", () => {
  const allowedSamples = [
    ["application/pdf", "report.pdf", "docs"],
    ["application/vnd.openxmlformats-officedocument.presentationml.presentation", "deck.pptx", "docs"],
    ["application/zip", "bundle.zip", "docs"],
    ["application/x-rar-compressed", "archive.rar", "docs"],
    ["", "backup.7z", "docs"],
    ["application/octet-stream", "data.csv", "docs"],
    ["application/octet-stream", "notes.md", "docs"],
    ["", "schema.json", "docs"],
    ["", "query.sql", "docs"],
    ["", "movie.mkv", "video"],
    ["", "photo.heic", "images"],
    ["audio/webm;codecs=opus", "voice.webm", "audio"],
    ["", "track.flac", "audio"],
    ["application/octet-stream", "custom.myext", "docs"],
  ];

  for (const [mime, name, expectedFolder] of allowedSamples) {
    assert.equal(validateMimeType(mime, name), true, `Expected ${name} (${mime}) to be allowed`);
    assert.equal(resolveMediaFolder(mime, name), expectedFolder);
  }
});

test("resolves fallback MIME types when client sends empty or generic octet-stream", () => {
  assert.equal(resolveMimeType("", "slides.pptx"), "application/vnd.openxmlformats-officedocument.presentationml.presentation");
  assert.equal(resolveMimeType("application/octet-stream", "photo.heic"), "image/heic");
  assert.equal(resolveMimeType("audio/webm;codecs=opus", "voice.webm"), "audio/webm");
});

test("blocks dangerous executables and script host files across MIME and extension", () => {
  const blockedSamples = [
    ["application/x-msdownload", "setup.exe"],
    ["text/plain", "payload.exe"],
    ["application/octet-stream", "script.bat"],
    ["application/octet-stream", "install.msi"],
    ["text/plain", "run.ps1"],
    ["application/x-vbscript", "macro.vbs"],
    ["application/java-archive", "tool.jar"],
    ["", "shortcut.lnk"],
  ];

  for (const [mime, name] of blockedSamples) {
    assert.equal(isBlockedFile(mime, name), true, `Expected ${name} (${mime}) to be blocked`);
    assert.equal(validateMimeType(mime, name), false);
    assert.throws(() => resolveMediaFolder(mime, name));
  }
});

test("enforces size limits per resolved category", () => {
  assert.doesNotThrow(() => validateUploadSize("application/octet-stream", 20 * 1024 * 1024, "archive.7z"));
  assert.throws(() => validateUploadSize("application/octet-stream", 15 * 1024 * 1024, "photo.heic"));
});

test("forces attachment disposition for active web types and keeps safe preview types inline", () => {
  assert.match(buildContentDispositionFileName("page.html", "text/html"), /^attachment;/);
  assert.match(buildContentDispositionFileName("vector.svg", "image/svg+xml"), /^attachment;/);
  assert.match(buildContentDispositionFileName("report.pdf", "application/pdf"), /^inline;/);
  assert.match(buildContentDispositionFileName("photo.png", "image/png"), /^inline;/);
});
