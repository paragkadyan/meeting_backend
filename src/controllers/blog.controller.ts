import path from "path";
import { v4 as uuidv4 } from "uuid";
import { prisma } from "../db/post";
import { bucketName, minioClient } from "../config/minio";
import { getPresignedGetUrl } from "../media/services/storage.service";
import { asyncHandler } from "../utils/asyncHandler";
import { apiError } from "../utils/apiError";
import { apiResponse } from "../utils/apiResponse";

const BLOG_IMAGE_PREFIX = "blog-images/";
const MAX_BLOG_IMAGES = 10;

function text(value: unknown): string | undefined {
  return typeof value === "string" ? value.trim() : undefined;
}

function stringList(value: unknown): string[] | undefined {
  if (value === undefined) return undefined;
  if (Array.isArray(value)) return value.map((item) => String(item).trim()).filter(Boolean);
  if (typeof value !== "string") throw new apiError(400, "Tags and images must be arrays");
  const raw = value.trim();
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (Array.isArray(parsed)) return parsed.map((item) => String(item).trim()).filter(Boolean);
  } catch {
    // Multipart clients often send tags as a comma separated string.
  }
  return raw.split(",").map((item) => item.trim()).filter(Boolean);
}

function uploadedFiles(req: Express.Request): Express.UploadedImage[] {
  return Array.isArray(req.files) ? req.files : [];
}

async function storeImages(files: Express.UploadedImage[]): Promise<string[]> {
  return Promise.all(files.map(async (file) => {
    const ext = path.extname(file.originalname).toLowerCase().replace(/[^.a-z0-9]/g, "").slice(0, 10);
    const objectKey = `${BLOG_IMAGE_PREFIX}${uuidv4()}${ext}`;
    await minioClient.putObject(bucketName, objectKey, file.buffer, file.size, { "Content-Type": file.mimetype });
    return objectKey;
  }));
}

async function deleteManagedImages(images: string[]): Promise<void> {
  await Promise.all(images.filter((image) => image.startsWith(BLOG_IMAGE_PREFIX)).map((image) => minioClient.removeObject(bucketName, image)));
}

async function withImageUrls<T extends { images: string[] }>(blog: T) {
  const images = await Promise.all(blog.images.map(async (image) =>
    image.startsWith(BLOG_IMAGE_PREFIX) ? getPresignedGetUrl(image) : image
  ));
  return { ...blog, images };
}

async function withAdminImageUrls<T extends { images: string[] }>(blog: T) {
  const imageUrls = await Promise.all(blog.images.map((image) =>
    image.startsWith(BLOG_IMAGE_PREFIX) ? getPresignedGetUrl(image) : image
  ));
  return { ...blog, imageUrls };
}

export const listBlogs = asyncHandler(async (req, res) => {
  const category = text(req.query.category);
  const tag = text(req.query.tag);
  const blogs = await prisma.blog.findMany({
    where: {
      ...(category ? { category: { equals: category, mode: "insensitive" as const } } : {}),
      ...(tag ? { tags: { has: tag } } : {}),
    },
    orderBy: [{ date: "desc" }, { createdAt: "desc" }],
    take: 100,
  });
  return res.status(200).json(new apiResponse(200, await Promise.all(blogs.map(withImageUrls)), "Blogs fetched successfully"));
});

export const listAdminBlogs = asyncHandler(async (req, res) => {
  const category = text(req.query.category);
  const tag = text(req.query.tag);
  const blogs = await prisma.blog.findMany({
    where: {
      ...(category ? { category: { equals: category, mode: "insensitive" as const } } : {}),
      ...(tag ? { tags: { has: tag } } : {}),
    },
    orderBy: [{ date: "desc" }, { createdAt: "desc" }],
    take: 100,
  });
  const data = await Promise.all(blogs.map(withAdminImageUrls));
  return res.status(200).json(new apiResponse(200, data, "Blogs fetched successfully"));
});

export const getBlog = asyncHandler(async (req, res) => {
  const blog = await prisma.blog.findUnique({ where: { id: req.params.id } });
  if (!blog) throw new apiError(404, "Blog not found");
  return res.status(200).json(new apiResponse(200, await withImageUrls(blog), "Blog fetched successfully"));
});

export const getAdminBlog = asyncHandler(async (req, res) => {
  const blog = await prisma.blog.findUnique({ where: { id: req.params.id } });
  if (!blog) throw new apiError(404, "Blog not found");
  return res.status(200).json(new apiResponse(200, await withAdminImageUrls(blog), "Blog fetched successfully"));
});

export const createBlog = asyncHandler(async (req, res) => {
  const title = text(req.body?.title);
  const description = text(req.body?.description);
  const category = text(req.body?.category);
  if (!title || !description || !category) throw new apiError(400, "Title, description and category are required");
  const tags = stringList(req.body?.tags) ?? [];
  const files = uploadedFiles(req);
  if (files.length > MAX_BLOG_IMAGES) throw new apiError(400, `A blog can have at most ${MAX_BLOG_IMAGES} images`);
  const dateValue = text(req.body?.date);
  const date = dateValue ? new Date(dateValue) : new Date();
  if (Number.isNaN(date.getTime())) throw new apiError(400, "Date must be a valid date");

  const images = [...(stringList(req.body?.images) ?? []), ...(await storeImages(files))];
  if (images.length > MAX_BLOG_IMAGES) {
    await deleteManagedImages(images);
    throw new apiError(400, `A blog can have at most ${MAX_BLOG_IMAGES} images`);
  }
  try {
    const blog = await prisma.blog.create({ data: { title, description, category, tags, date, images } });
    return res.status(201).json(new apiResponse(201, await withAdminImageUrls(blog), "Blog created successfully"));
  } catch (error) {
    await deleteManagedImages(images);
    throw error;
  }
});

export const updateBlog = asyncHandler(async (req, res) => {
  const existing = await prisma.blog.findUnique({ where: { id: req.params.id } });
  if (!existing) throw new apiError(404, "Blog not found");
  const data: { title?: string; description?: string; category?: string; tags?: string[]; date?: Date; images?: string[] } = {};
  for (const field of ["title", "description", "category"] as const) {
    const value = text(req.body?.[field]);
    if (value !== undefined) {
      if (!value) throw new apiError(400, `${field} cannot be empty`);
      data[field] = value;
    }
  }
  const tags = stringList(req.body?.tags);
  if (tags) data.tags = tags;
  const dateValue = text(req.body?.date);
  if (dateValue) {
    const date = new Date(dateValue);
    if (Number.isNaN(date.getTime())) throw new apiError(400, "Date must be a valid date");
    data.date = date;
  }
  const suppliedImages = stringList(req.body?.images);
  const files = uploadedFiles(req);
  if (suppliedImages || files.length) {
    const images = suppliedImages ?? [...existing.images];
    const newImages = await storeImages(files);
    data.images = [...images, ...newImages];
    if (data.images.length > MAX_BLOG_IMAGES) {
      await deleteManagedImages(newImages);
      throw new apiError(400, `A blog can have at most ${MAX_BLOG_IMAGES} images`);
    }
  }
  let blog;
  try {
    blog = await prisma.blog.update({ where: { id: existing.id }, data });
  } catch (error) {
    if (data.images) await deleteManagedImages(data.images.filter((image) => !existing.images.includes(image)));
    throw error;
  }
  if (suppliedImages) {
    const kept = new Set(suppliedImages);
    await deleteManagedImages(existing.images.filter((image) => !kept.has(image)));
  }
  return res.status(200).json(new apiResponse(200, await withAdminImageUrls(blog), "Blog updated successfully"));
});

export const deleteBlog = asyncHandler(async (req, res) => {
  const blog = await prisma.blog.findUnique({ where: { id: req.params.id } });
  if (!blog) throw new apiError(404, "Blog not found");
  await prisma.blog.delete({ where: { id: blog.id } });
  await deleteManagedImages(blog.images);
  return res.status(200).json(new apiResponse(200, {}, "Blog deleted successfully"));
});
