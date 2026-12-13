import { Router } from "express";
import { listFaqs } from "../controllers/faq.controller";

const router = Router();
router.get("/", listFaqs);

export default router;
