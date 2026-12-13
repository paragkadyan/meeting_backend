import { Router } from 'express';
import { addUser, adminDashboard, adminLogin, changeAdminPassword, getAllUsers, getfeedbacks } from '../controllers/admin.controller';
import { adminAuthMiddleware } from '../middleware/adminAuth.middleware';
import { createBlog, deleteBlog, getAdminBlog, listAdminBlogs, updateBlog } from '../controllers/blog.controller';
import { createFaq, deleteFaq, listAdminFaqs, updateFaq } from '../controllers/faq.controller';
import { imageUploadMiddleware } from '../middleware/imageUpload.middleware';

const router = Router();
router.post('/login', adminLogin);
router.get('/dashboard', adminAuthMiddleware, adminDashboard);

router.get('/users', adminAuthMiddleware, getAllUsers);
router.get('/feedbacks', adminAuthMiddleware, getfeedbacks);
router.post('/users', adminAuthMiddleware, addUser);
router.post('/change-password', adminAuthMiddleware, changeAdminPassword);

router.get('/blogs', adminAuthMiddleware, listAdminBlogs);
router.get('/blogs/:id', adminAuthMiddleware, getAdminBlog);
router.post('/blogs', adminAuthMiddleware, imageUploadMiddleware.array('images'), createBlog);
router.patch('/blogs/:id', adminAuthMiddleware, imageUploadMiddleware.array('images'), updateBlog);
router.delete('/blogs/:id', adminAuthMiddleware, deleteBlog);

router.get('/faqs', adminAuthMiddleware, listAdminFaqs);
router.post('/faqs', adminAuthMiddleware, createFaq);
router.patch('/faqs/:id', adminAuthMiddleware, updateFaq);
router.delete('/faqs/:id', adminAuthMiddleware, deleteFaq);


export default router;
