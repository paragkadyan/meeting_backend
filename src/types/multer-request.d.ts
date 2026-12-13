import "express";

declare global {
  namespace Express {
    interface UploadedImage {
      originalname: string;
      mimetype: string;
      size: number;
      buffer: Buffer;
    }
    interface Request {
      file?: UploadedImage;
      files?: UploadedImage[];
    }
  }
}

export {};
