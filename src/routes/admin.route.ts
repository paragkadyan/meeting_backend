import { Router } from 'express';
import { addUser, adminDashboard, adminLogin, changeAdminPassword, getAllUsers, getfeedbacks } from '../controllers/admin.controller';
import { adminAuthMiddleware } from '../middleware/adminAuth.middleware';

const router = Router();
router.post('/login', adminLogin);
router.get('/dashboard', adminAuthMiddleware, adminDashboard);

router.get('/users', adminAuthMiddleware, getAllUsers);
router.get('/feedbacks', adminAuthMiddleware, getfeedbacks);
router.post('/users', adminAuthMiddleware, addUser);
router.post('/change-password', adminAuthMiddleware, changeAdminPassword);


export default router;