import { Router } from "express";
import { getBlog, listBlogs } from "../controllers/blog.controller";

const router = Router();
router.get("/", listBlogs);
router.get("/:id", getBlog);

export default router;
