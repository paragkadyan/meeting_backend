import { prisma } from "../db/post";
import { asyncHandler } from "../utils/asyncHandler";
import { apiError } from "../utils/apiError";
import { apiResponse } from "../utils/apiResponse";

function requiredText(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

export const listFaqs = asyncHandler(async (_req, res) => {
  const faqs = await prisma.fAQ.findMany({ where: { isActive: true }, orderBy: { createdAt: "asc" } });
  return res.status(200).json(new apiResponse(200, faqs, "FAQs fetched successfully"));
});

export const listAdminFaqs = asyncHandler(async (_req, res) => {
  const faqs = await prisma.fAQ.findMany({ orderBy: { createdAt: "desc" } });
  return res.status(200).json(new apiResponse(200, faqs, "FAQs fetched successfully"));
});

export const createFaq = asyncHandler(async (req, res) => {
  const question = requiredText(req.body?.question);
  const answer = requiredText(req.body?.answer);
  if (!question || !answer) throw new apiError(400, "Question and answer are required");
  if (req.body?.isActive !== undefined && ![true, false, "true", "false"].includes(req.body.isActive)) {
    throw new apiError(400, "isActive must be a boolean");
  }
  const isActive = req.body?.isActive === undefined ? true : req.body.isActive === true || req.body.isActive === "true";
  const faq = await prisma.fAQ.create({ data: { question, answer, isActive } });
  return res.status(201).json(new apiResponse(201, faq, "FAQ created successfully"));
});

export const updateFaq = asyncHandler(async (req, res) => {
  const existing = await prisma.fAQ.findUnique({ where: { id: req.params.id } });
  if (!existing) throw new apiError(404, "FAQ not found");
  const data: { question?: string; answer?: string; isActive?: boolean } = {};
  for (const field of ["question", "answer"] as const) {
    if (req.body?.[field] !== undefined) {
      const value = requiredText(req.body[field]);
      if (!value) throw new apiError(400, `${field} cannot be empty`);
      data[field] = value;
    }
  }
  if (req.body?.isActive !== undefined) {
    if (![true, false, "true", "false"].includes(req.body.isActive)) throw new apiError(400, "isActive must be a boolean");
    data.isActive = req.body.isActive === true || req.body.isActive === "true";
  }
  const faq = await prisma.fAQ.update({ where: { id: existing.id }, data });
  return res.status(200).json(new apiResponse(200, faq, "FAQ updated successfully"));
});

export const deleteFaq = asyncHandler(async (req, res) => {
  const existing = await prisma.fAQ.findUnique({ where: { id: req.params.id } });
  if (!existing) throw new apiError(404, "FAQ not found");
  await prisma.fAQ.delete({ where: { id: existing.id } });
  return res.status(200).json(new apiResponse(200, {}, "FAQ deleted successfully"));
});
