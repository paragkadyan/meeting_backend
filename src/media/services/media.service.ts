import { v4 as uuidv4 } from "uuid";
import { createMediaRecord, deleteMediaById, getMediaById, getMediaByIds, MediaRecord } from "../repositories/media.repository";
import { extractExtension, resolveMediaFolder, resolveMimeType, validateUploadSize } from "../utils/fileType";
import { deleteObject, uploadObject, getPresignedGetUrl } from "./storage.service";
import { isUserInChat } from "../repositories/chat.repository";
import { apiError } from "../../utils/apiError";

interface UploadPayload {
  originalName: string;
  mimeType: string;
  size: number;
  buffer: Buffer;
  chatId: string;
  senderId: string;
}

export async function uploadMedia(payload: UploadPayload): Promise<{ fileId: string; proxyUrl: string }> {
  const isParticipant = await isUserInChat(payload.chatId, payload.senderId);
  if (!isParticipant) {
    throw new apiError(403, "You are not a participant of this conversation");
  }

  const normalizedMimeType = resolveMimeType(payload.mimeType, payload.originalName);

  try {
    validateUploadSize(normalizedMimeType, payload.size, payload.originalName);
  } catch (error) {
    const message = error instanceof Error ? error.message : "File exceeds upload size limit";
    throw new apiError(400, message);
  }

  const folder = resolveMediaFolder(normalizedMimeType, payload.originalName);
  const fileId = uuidv4();
  const originalFileName = payload.originalName.trim() || `${fileId}.bin`;
  const rawExtension = extractExtension(originalFileName);
  const extension = rawExtension.replace(/[^a-z0-9]/g, "") || "bin";
  const objectFileName = `${fileId}-${Date.now()}.${extension}`;
  const objectKey = `${folder}/${objectFileName}`;

  await uploadObject(objectKey, payload.buffer, normalizedMimeType);

  const record: MediaRecord = {
    id: fileId,
    fileName: originalFileName,
    objectKey,
    fileType: folder,
    mimeType: normalizedMimeType,
    size: payload.size,
    chatId: payload.chatId,
    senderId: payload.senderId,
    createdAt: new Date(),
  };

  await createMediaRecord(record);

  return {
    fileId,
    proxyUrl: `/file/${fileId}`,
  };
}

export async function resolveSecureFileAccess(fileId: string, userId: string): Promise<string> {
  const media = await getMediaById(fileId);
  if (!media) {
    throw new apiError(404, "File not found");
  }

  const allowed = await isUserInChat(media.chatId, userId);
  if (!allowed) {
    throw new apiError(403, "You are not allowed to access this file");
  }

  return getPresignedGetUrl(media.objectKey, media.fileName, media.mimeType);
}

export async function resolveBatchFileAccess(fileIds: string[], userId: string) {
  const mediaRows = await getMediaByIds(fileIds);

  const urls = await Promise.all(
    mediaRows.map(async (media) => {
      const allowed = await isUserInChat(media.chatId, userId);
      if (!allowed) {
        return { fileId: media.id, error: "forbidden" };
      }

      const url = await getPresignedGetUrl(media.objectKey, media.fileName, media.mimeType);
      return {
        fileId: media.id,
        proxyUrl: `/file/${media.id}`,
        directUrl: url,
        filename: media.fileName,
      };
    })
  );

  return urls;
}

export async function deleteMedia(fileId: string, userId: string): Promise<void> {
  const media = await getMediaById(fileId);
  if (!media) {
    throw new apiError(404, "File not found");
  }

  const allowed = await isUserInChat(media.chatId, userId);
  if (!allowed) {
    throw new apiError(403, "You are not allowed to delete this file");
  }

  await deleteObject(media.objectKey);
  await deleteMediaById(fileId);
}
