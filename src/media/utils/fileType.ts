import { apiError } from "../../utils/apiError";

export type MediaType = "images" | "audio" | "video" | "docs";

const GENERIC_MIME_TYPES = new Set([
  "",
  "application/octet-stream",
  "binary/octet-stream",
]);

/**
 * Dangerous executables, installers, system binaries, and script-host formats
 * blocked across backend, web, and mobile.
 */
export const BLOCKED_EXTENSIONS = new Set([
  "exe", "msi", "msp", "mst", "com", "bat", "cmd", "scr", "pif", "cpl",
  "msc", "hta", "vbs", "vbe", "jse", "wsf", "wsh", "ps1", "psm1", "psd1",
  "reg", "lnk", "inf", "scf", "url", "dll", "sys", "drv", "ocx", "vxd",
  "ade", "adp", "app", "bas", "chm", "crt", "hlp", "ins", "isp", "mdb",
  "mde", "pcd", "sct", "shb", "shs", "jar",
]);

export const BLOCKED_MIME_TYPES = new Set([
  "application/x-msdownload",
  "application/x-dosexec",
  "application/x-msdos-program",
  "application/x-executable",
  "application/x-msi",
  "application/x-ms-installer",
  "application/x-bat",
  "application/bat",
  "application/hta",
  "application/x-powershell",
  "application/x-vbscript",
  "text/vbscript",
  "application/x-ms-shortcut",
  "application/java-archive",
  "application/x-java-archive",
  "application/vnd.microsoft.portable-executable",
]);

/** Fallback extension-to-MIME map for browsers/devices that report empty or generic MIME types. */
export const EXTENSION_MIME_TYPES: Record<string, string> = {
  // Images
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  png: "image/png",
  gif: "image/gif",
  webp: "image/webp",
  bmp: "image/bmp",
  svg: "image/svg+xml",
  ico: "image/x-icon",
  heic: "image/heic",
  heif: "image/heif",
  avif: "image/avif",
  tif: "image/tiff",
  tiff: "image/tiff",

  // Audio
  mp3: "audio/mpeg",
  wav: "audio/wav",
  ogg: "audio/ogg",
  oga: "audio/ogg",
  opus: "audio/opus",
  weba: "audio/webm",
  m4a: "audio/mp4",
  aac: "audio/aac",
  flac: "audio/flac",
  amr: "audio/amr",
  wma: "audio/x-ms-wma",
  aiff: "audio/aiff",
  mid: "audio/midi",
  midi: "audio/midi",

  // Video
  mp4: "video/mp4",
  m4v: "video/x-m4v",
  mov: "video/quicktime",
  webm: "video/webm",
  ogv: "video/ogg",
  mkv: "video/x-matroska",
  avi: "video/x-msvideo",
  wmv: "video/x-ms-wmv",
  flv: "video/x-flv",
  "3gp": "video/3gpp",
  mpeg: "video/mpeg",
  mpg: "video/mpeg",

  // Documents & Office
  pdf: "application/pdf",
  doc: "application/msword",
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  xls: "application/vnd.ms-excel",
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ppt: "application/vnd.ms-powerpoint",
  pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  odt: "application/vnd.oasis.opendocument.text",
  ods: "application/vnd.oasis.opendocument.spreadsheet",
  odp: "application/vnd.oasis.opendocument.presentation",
  rtf: "application/rtf",
  pages: "application/vnd.apple.pages",
  numbers: "application/vnd.apple.numbers",
  key: "application/vnd.apple.keynote",
  epub: "application/epub+zip",

  // Text, Data & Code
  txt: "text/plain",
  md: "text/markdown",
  markdown: "text/markdown",
  csv: "text/csv",
  tsv: "text/tab-separated-values",
  json: "application/json",
  jsonl: "application/x-ndjson",
  xml: "application/xml",
  yaml: "application/yaml",
  yml: "application/yaml",
  toml: "application/toml",
  ini: "text/plain",
  conf: "text/plain",
  log: "text/plain",
  sql: "application/sql",
  html: "text/html",
  htm: "text/html",
  css: "text/css",
  scss: "text/x-scss",
  js: "text/javascript",
  mjs: "text/javascript",
  cjs: "text/javascript",
  ts: "text/typescript",
  tsx: "text/tsx",
  jsx: "text/jsx",
  py: "text/x-python",
  java: "text/x-java-source",
  c: "text/x-c",
  cpp: "text/x-c++",
  h: "text/x-c",
  hpp: "text/x-c++",
  cs: "text/plain",
  go: "text/x-go",
  rs: "text/rust",
  php: "application/x-httpd-php",
  rb: "text/x-ruby",
  swift: "text/x-swift",
  kt: "text/x-kotlin",
  dart: "text/plain",
  sh: "application/x-sh",
  env: "text/plain",
  diff: "text/x-diff",
  patch: "text/x-diff",
  srt: "application/x-subrip",
  vtt: "text/vtt",
  eml: "message/rfc822",

  // Archives
  zip: "application/zip",
  rar: "application/vnd.rar",
  "7z": "application/x-7z-compressed",
  tar: "application/x-tar",
  gz: "application/gzip",
  tgz: "application/gzip",
  bz2: "application/x-bzip2",
  xz: "application/x-xz",

  // Design, Fonts, Mobile & Misc
  psd: "image/vnd.adobe.photoshop",
  ai: "application/postscript",
  eps: "application/postscript",
  ttf: "font/ttf",
  otf: "font/otf",
  woff: "font/woff",
  woff2: "font/woff2",
  ics: "text/calendar",
  vcf: "text/vcard",
  geojson: "application/geo+json",
  gpx: "application/gpx+xml",
  apk: "application/vnd.android.package-archive",
  dmg: "application/x-apple-diskimage",
  iso: "application/x-iso9660-image",
  sqlite: "application/vnd.sqlite3",
  db: "application/x-sqlite3",
  torrent: "application/x-bittorrent",
};

export const MAX_UPLOAD_BYTES = Number(process.env.MEDIA_MAX_UPLOAD_BYTES || 25 * 1024 * 1024);
const DEFAULT_UPLOAD_LIMITS: Record<MediaType, number> = {
  images: Number(process.env.MEDIA_IMAGE_MAX_UPLOAD_BYTES || 10 * 1024 * 1024),
  audio: Number(process.env.MEDIA_AUDIO_MAX_UPLOAD_BYTES || 20 * 1024 * 1024),
  video: Number(process.env.MEDIA_VIDEO_MAX_UPLOAD_BYTES || 100 * 1024 * 1024),
  docs: Number(process.env.MEDIA_DOC_MAX_UPLOAD_BYTES || 25 * 1024 * 1024),
};

const MEDIA_TYPE_LABELS: Record<MediaType, string> = {
  images: "Image",
  audio: "Audio",
  video: "Video",
  docs: "File",
};

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(0)}MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(0)}KB`;
  }
  return `${bytes} bytes`;
}

export function extractExtension(fileName?: string): string {
  if (!fileName || !fileName.includes(".")) return "";
  return fileName.split(".").pop()?.trim().toLowerCase() ?? "";
}

export function normalizeMimeType(mimeType?: string): string {
  return (mimeType ?? "").split(";")[0].trim().toLowerCase();
}

export function resolveMimeType(mimeType?: string, fileName?: string): string {
  const normalized = normalizeMimeType(mimeType);
  if (!GENERIC_MIME_TYPES.has(normalized)) {
    return normalized;
  }

  const ext = extractExtension(fileName);
  if (ext && EXTENSION_MIME_TYPES[ext]) {
    return EXTENSION_MIME_TYPES[ext];
  }

  return "application/octet-stream";
}

export function isBlockedFile(mimeType?: string, fileName?: string): boolean {
  const ext = extractExtension(fileName);
  if (ext && BLOCKED_EXTENSIONS.has(ext)) {
    return true;
  }

  const normalized = normalizeMimeType(mimeType);
  if (normalized && BLOCKED_MIME_TYPES.has(normalized)) {
    return true;
  }

  const resolved = resolveMimeType(mimeType, fileName);
  return BLOCKED_MIME_TYPES.has(resolved);
}

export function resolveMediaFolder(mimeType: string, fileName?: string): MediaType {
  if (isBlockedFile(mimeType, fileName)) {
    throw new apiError(400, "This file type is not allowed for security reasons");
  }

  const resolved = resolveMimeType(mimeType, fileName);
  if (resolved.startsWith("image/")) return "images";
  if (resolved.startsWith("audio/")) return "audio";
  if (resolved.startsWith("video/")) return "video";
  return "docs";
}

export function validateMimeType(mimeType: string, fileName?: string): boolean {
  return !isBlockedFile(mimeType, fileName);
}

export function getUploadLimitBytes(mimeType: string, fileName?: string): number {
  const mediaType = resolveMediaFolder(mimeType, fileName);
  return DEFAULT_UPLOAD_LIMITS[mediaType];
}

export function validateUploadSize(mimeType: string, size: number, fileName?: string): void {
  const mediaType = resolveMediaFolder(mimeType, fileName);
  const maxSize = DEFAULT_UPLOAD_LIMITS[mediaType];
  if (size > maxSize) {
    const fileType = MEDIA_TYPE_LABELS[mediaType];
    throw new apiError(
      400,
      `${fileType} file size (${formatBytes(size)}) exceeds maximum allowed size of ${formatBytes(maxSize)}`
    );
  }
}
