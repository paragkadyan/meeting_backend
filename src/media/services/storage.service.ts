import { bucketName, minioClient, presignClient } from "../../config/minio";
import { normalizeMimeType } from "../utils/fileType";

const PRESIGNED_EXPIRY_SECONDS = Number(process.env.MINIO_PRESIGNED_EXPIRY_SECONDS || 60);

/** Active web/script types are forced to download on direct navigation instead of executing inline. */
const ATTACHMENT_ONLY_MIME_TYPES = new Set([
  "text/html",
  "application/xhtml+xml",
  "image/svg+xml",
  "application/xml",
  "text/xml",
  "application/javascript",
  "text/javascript",
  "application/ecmascript",
]);

export async function uploadObject(objectKey: string, buffer: Buffer, mimeType: string): Promise<void> {
  await minioClient.putObject(bucketName, objectKey, buffer, buffer.length, {
    "Content-Type": mimeType,
  });
}

export function buildContentDispositionFileName(fileName: string, mimeType?: string): string {
  const sanitized = fileName.replace(/[\r\n"]/g, "_");
  const normalized = normalizeMimeType(mimeType);
  const disposition = ATTACHMENT_ONLY_MIME_TYPES.has(normalized) ? "attachment" : "inline";
  return `${disposition}; filename="${sanitized}"; filename*=UTF-8''${encodeURIComponent(sanitized)}`;
}

export async function getPresignedGetUrl(objectKey: string, fileName?: string, mimeType?: string): Promise<string> {
  const reqParams = fileName
    ? {
        "response-content-disposition": buildContentDispositionFileName(fileName, mimeType),
      }
    : undefined;

  // Signed for the client-reachable host (see presignClient in config/minio.ts).
  return presignClient.presignedGetObject(bucketName, objectKey, PRESIGNED_EXPIRY_SECONDS, reqParams);
}

export async function deleteObject(objectKey: string): Promise<void> {
  await minioClient.removeObject(bucketName, objectKey);
}
