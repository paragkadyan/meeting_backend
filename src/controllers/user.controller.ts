import { Request, Response } from 'express';
import { v4 as uuidv4 } from 'uuid';
import bcrypt from 'bcryptjs';
import { signAccessToken, signRefreshToken, verifyRefreshToken } from '../utils/jwt';
import { registerRefreshToken, revokeRefreshToken, revokeAllOnCompromise, rotateRefreshToken } from '../services/token.service';
import { COOKIE_DOMAIN, FRONTEND_ORIGIN } from '../config/env';
import { prisma } from '../db/post';
import { asyncHandler } from "../utils/asyncHandler";
import { generateOTP, getOTP, genResetToken, getResetToken, clearOTP, clearResetToken } from '../services/auth.service';
import { sendTemplatedEmail } from '../services/email.service';
import { clearSignupData, getSignupOTP, getTempSignupData, saveSignupOTP, saveTempSignupData } from '../services/tempUser.service';
import { apiResponse } from '../utils/apiResponse';
import { apiError } from '../utils/apiError';
import { verifyGoogleToken } from '../utils/googleAuth';
import { redis } from '../db/redis';
import { clearSessionCookies, deliverSession, getRefreshTokenFromRequest, usesTokenSession } from '../utils/session';
import { deleteProfilePicture, replaceProfilePicture } from '../services/minioAsset.service';

const normalizeEmail = (value: unknown): string =>
  typeof value === 'string' ? value.trim().toLowerCase() : '';

const findUserByEmail = (email: string) =>
  prisma.user.findFirst({
    where: { email: { equals: email, mode: 'insensitive' } },
  });

export const signup = asyncHandler(async (req: Request, res: Response) => {
  const { name, lname, password } = req.body;
  const email = normalizeEmail(req.body?.email);


  if (!email || !password || !name || !lname)
    throw new apiError(400, 'Name, email and password are required.');


  const existingUser = await findUserByEmail(email);

  if (existingUser) {
    throw new apiError(409, 'Email already in use.');
  }

  const passwordHash = await bcrypt.hash(password, 10);

  await saveTempSignupData(email, { name, email, passwordHash, lname });
  const otp = Math.floor(100000 + Math.random() * 900000).toString();
  await saveSignupOTP(email, otp);
  console.log("Signup OTP:", otp);

  await sendTemplatedEmail({
    to: email,
    subject: "Your Signup OTP Code",
    templateName: "otp.html",
    variables: {
      otp: otp,
    },
  });

  const response = new apiResponse(200, { user: { email, name } }, 'Signup initiated. OTP sent to email.');

  return res.status(200).json(response);
});

export const resendSignupOTP = asyncHandler(async (req: Request, res: Response) => {
  const email = normalizeEmail(req.body?.email);
  if (!email) throw new apiError(400, 'Email is required');
  const tempData = await getTempSignupData(email);
  if (!tempData) throw new apiError(400, 'No signup session found. Please signup again.');
  const otp = Math.floor(100000 + Math.random() * 900000).toString();
  await saveSignupOTP(email, otp);
  console.log("Resent Signup OTP:", otp);
  await sendTemplatedEmail({
    to: email,
    subject: "Your Resent Signup OTP Code",
    templateName: "otp.html",
    variables: {
      otp: otp,
    },
  });

  const response = new apiResponse(200, { user: { email } }, 'OTP resent successfully.');
  return res.status(200).json(response);
});

export const verifySignupOTP = asyncHandler(async (req: Request, res: Response) => {
  const email = normalizeEmail(req.body?.email);
  const otp = typeof req.body?.otp === 'string' ? req.body.otp.trim() : '';

  if (!email || !otp) {
    throw new apiError(400, 'Email and OTP are required');
  }

  const savedOtp = await getSignupOTP(email);

  if (!savedOtp || savedOtp !== otp) {
    throw new apiError(400, 'Invalid or expired OTP');
  }

  const tempData = await getTempSignupData(email);

  if (!tempData) {
    throw new apiError(400, 'Session expired. Signup again.');
  }

  const existingUser = await findUserByEmail(email);
  if (existingUser) {
    await clearSignupData(email);
    throw new apiError(409, 'Email already in use.');
  }

  const newUser = await prisma.user.create({
    data: {
      name: tempData.name,
      email: tempData.email,
      password: tempData.passwordHash,
      lname: tempData.lname,
    },
  });

  await clearSignupData(email);

  const jti = uuidv4();
  const refreshToken = signRefreshToken({ userId: newUser.id, jti });
  const accessToken = signAccessToken({ userId: newUser.id });

  await sendTemplatedEmail({
    to: email,
    subject: "Welcome to Our App 🎉",
    templateName: "welcome.html",
    variables: {
      name: tempData.name || tempData.email,
      appName: "Heyllow",
      loginUrl: FRONTEND_ORIGIN as string,
    },
  });


  await registerRefreshToken(newUser.id, jti, refreshToken);

  const session = deliverSession(req, res, { accessToken, refreshToken });

  const response = new apiResponse(201, { user: { id: newUser.id, email: newUser.email, name: newUser.name, lname: newUser.lname }, accessToken, ...session }, 'Signup successful.');
  return res.status(201).json(response);

});

export const login = asyncHandler(async (req: Request, res: Response) => {
  const email = normalizeEmail(req.body?.email);
  const { password } = req.body ?? {};

  if (!email || !password) throw new apiError(400, 'email and password required');

  const user = await findUserByEmail(email);
  if (!user) throw new apiError(401, 'invalid credentials');
  if (!user.password || user.authProvider == 'GOOGLE') {
    throw new apiError(400, `Please login using ${user.authProvider}`);
  }
  const ok = await bcrypt.compare(password, user.password);
  if (!ok) throw new apiError(401, 'invalid credentials');


  const accessToken = signAccessToken({ userId: user.id });
  const jti = uuidv4();
  const refreshToken = signRefreshToken({ userId: user.id, jti });
  await registerRefreshToken(user.id, jti, refreshToken);


  const session = deliverSession(req, res, { accessToken, refreshToken });

  const response = new apiResponse(200, { user: { id: user.id, email: user.email, name: user.name, lname: user.lname, profilePhoto: user.profileURL, authProvider: user.authProvider, phNumber: user.mobileNumber, dob: user.dob }, accessToken, ...session }, 'login successful');
  return res.status(200).json(response);
});

export const forgotPassword = asyncHandler(async (req: Request, res: Response) => {
  const email = normalizeEmail(req.body?.email);
  if (!email) throw new apiError(400, 'Email is required');


  const user = await findUserByEmail(email);
  if (!user) {
    throw new apiError(400, 'If the email is registered, an OTP has been sent.');
  }

  const otp = Math.floor(100000 + Math.random() * 900000).toString();

  await generateOTP(user.id, otp);

  await sendTemplatedEmail({
    to: user.email,
    subject: "Your Reset OTP Code",
    templateName: "otp.html",
    variables: {
      otp: otp,
    },
  });


  console.log("OTP for password reset:", otp);

  const response = new apiResponse(200, { user: { email: user.email } }, 'OTP has been sent to your email.');

  return res.status(200).json(response);
});

export const verifyResetOtp = asyncHandler(async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const otp = typeof req.body?.otp === 'string' ? req.body.otp.trim() : '';

  if (!email || !otp) {
    throw new apiError(400, 'Email and OTP are required');
  }

  const user = await findUserByEmail(email);
  if (!user) throw new apiError(400, 'Invalid request');

  const savedOtp = await getOTP(user.id);

  if (!savedOtp || savedOtp !== otp) {
    throw new apiError(400, 'Invalid or expired OTP');
  }
  await clearOTP(user.id);
  const resetToken = crypto.randomUUID();
  await genResetToken(user.id, resetToken);

  const response = new apiResponse(200, { user: { resetToken } }, 'OTP verified successfully.');

  return res.status(200).json(response)
});

export const resetPassword = asyncHandler(async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const { newPassword, resetToken } = req.body ?? {};

  if (!email || !newPassword || !resetToken) {
    throw new apiError(400, 'Email, new password and reset token are required');
  }

  const user = await findUserByEmail(email);
  if (!user) throw new apiError(400, "Invalid request")

  const savedResetToken = await getResetToken(user.id);

  if (!savedResetToken || savedResetToken !== resetToken) {
    throw new apiError(400, "Invalid or expired reset token")
  }

  const passwordHash = await bcrypt.hash(newPassword, 10);

  await prisma.user.update({
    where: { id: user.id },
    data: { password: passwordHash },
  });

  await clearResetToken(user.id);
  await revokeAllOnCompromise(user.id);

  const response = new apiResponse(200, {}, 'Password reset successful.');

  return res.status(200).json(response);
});

// Public route: possession of the refresh token is what authorizes revoking
// it. Requiring a valid access token here meant an expired session couldn't
// log out cleanly (the old refresh token had already been rotated away).
export const logout = asyncHandler(async (req: Request, res: Response) => {
  const token = getRefreshTokenFromRequest(req);
  if (token) {
    try {
      const payload = verifyRefreshToken(token);
      if (payload.userId && payload.jti) await revokeRefreshToken(payload.userId, payload.jti);
    } catch (error) {
      // Already expired or invalid: nothing to revoke, still log out.
    }
  }

  if (!usesTokenSession(req)) clearSessionCookies(res);

  const response = new apiResponse(200, {}, 'Logout successful.');
  return res.json(response);
});

export const changePassword = asyncHandler(async (req: Request, res: Response) => {
  const userId = req.user?.id;

  const { currentPassword, newPassword } = req.body;

  const user = await prisma.user.findUnique({ where: { id: userId } });
  if (!user) {
    throw new apiError(404, 'User not found');
  }
  const AuthProvider = user?.authProvider;

  if (AuthProvider == 'LOCAL' || AuthProvider == 'BOTH') {

    if (!currentPassword || !newPassword) {
      throw new apiError(400, 'current password and new password are required');
    }
    if (!user.password) {
      throw new apiError(400, `Please login using ${user.authProvider}`);
    }
    const passwordMatch = await bcrypt.compare(currentPassword, user.password);
    if (!passwordMatch) {
      throw new apiError(401, 'Current password is incorrect');
    }
    const newPasswordMatch = await bcrypt.compare(newPassword, user.password);
    if (newPasswordMatch) {
      throw new apiError(400, 'New password must be different from the current password');
    }
  }
  else if (AuthProvider == 'GOOGLE') {
    if (!newPassword) {
      throw new apiError(400, 'new password is required');
    }
  }
  const newPasswordHash = await bcrypt.hash(newPassword, 10);
  await prisma.user.update({
    where: { id: userId },
    data: {
      password: newPasswordHash,
      authProvider: 'BOTH'
    },
  });
  await revokeAllOnCompromise(user.id);

  // Every session was just revoked. Issue a fresh session for this caller
  // (cookies on web, body tokens on mobile/desktop) so the device that made the
  // change stays signed in while all other sessions are signed out.
  const jti = uuidv4();
  const accessToken = signAccessToken({ userId: user.id });
  const refreshToken = signRefreshToken({ userId: user.id, jti });
  await registerRefreshToken(user.id, jti, refreshToken);
  const session = deliverSession(req, res, { accessToken, refreshToken });

  const response = new apiResponse(200, { user: { id: user.id, email: user.email, name: user.name, lname: user.lname, profilePhoto: user.profileURL, authProvider: 'BOTH', phNumber: user.mobileNumber, dob: user.dob }, accessToken, ...session }, 'Password changed successfully.');
  return res.status(200).json(response);
});

export const editProfile = asyncHandler(async (req: Request, res: Response) => {
  const userId = req.user?.id;
  const { name, location, dob, mobileNumber, lname } = req.body;
  const file = req.file;

  if (!userId) {
    throw new apiError(401, 'Unauthorized');
  }

  const currentUser = await prisma.user.findUnique({ where: { id: userId } });
  if (!currentUser) {
    throw new apiError(404, 'User not found');
  }

  const updateData: any = {};

  if (name) {
    updateData.name = name;
  }
  if (location) {
    updateData.location = location;
  }
  if (dob) {
    if (Number.isNaN(Date.parse(dob))) {
      throw new apiError(400, 'Date of birth must be a valid date.');
    }
    updateData.dob = dob;
  }
  if (mobileNumber) {
    updateData.mobileNumber = mobileNumber;
  }
  if (lname) {
    updateData.lname = lname;
  }
  if (file) {
    updateData.profileURL = await replaceProfilePicture(userId, file, currentUser.profileURL);
  } else if (req.body.profileURL === null || req.body.profileURL === 'null') {
    await deleteProfilePicture(currentUser.profileURL);
    updateData.profileURL = null;
  } else if (req.body.profileURL !== undefined) {
    throw new apiError(400, 'Upload profile pictures as multipart file field "profilePicture"');
  }

  if (Object.keys(updateData).length === 0) {
    throw new apiError(400, 'No data provided for update.');
  }

  let user;
  try {
    user = await prisma.user.update({
      where: { id: userId },
      data: updateData,
    });
  } catch (error) {
    // mobileNumber is unique; surface the clash instead of a generic 500.
    if ((error as { code?: string })?.code === 'P2002') {
      throw new apiError(409, 'This phone number is already used by another account.');
    }
    throw error;
  }

  // Emit socket event to notify other users about profile update
  try {
    const { getIO } = await import('../socket/index');
    const io = getIO();

    // Get all conversations this user is part of
    const userConversations = await prisma.conversationParticipant.findMany({
      where: { userId: userId! },
      select: { convoId: true }
    });

    // Emit to each conversation room so all members get notified
    const profileUpdate = {
      userId: user.id,
      name: user.name,
      lname: user.lname,
      profileURL: user.profileURL,
      email: user.email,
      mobileNumber: user.mobileNumber,
    };

    userConversations.forEach((convo) => {
      io.to(`room:${convo.convoId}`).emit('profileUpdated', profileUpdate);
    });

    // Also emit to user's own room for multi-device sync
    io.to(`user:${userId}`).emit('profileUpdated', profileUpdate);
  } catch (error) {
    console.error('Failed to emit profileUpdated event:', error);
  }

  const response = new apiResponse(200, { user: { id: user.id, email: user.email, name: user.name, lname: user.lname, profileURL: user.profileURL, profilePhoto: user.profileURL, mobileNumber: user.mobileNumber, phNumber: user.mobileNumber, dob: user.dob, location: user.location, authProvider: user.authProvider } }, 'Profile edited successfully.');
  return res.status(200).json(response);
});

export const deleteAccount = asyncHandler(async (req: Request, res: Response) => {
  const userId = req.user?.id;
  const user = await prisma.user.findUnique({ where: { id: userId }, select: { profileURL: true } });
  await deleteProfilePicture(user?.profileURL);
  await prisma.user.delete({ where: { id: userId } });
  await revokeAllOnCompromise(userId!);
  if (!usesTokenSession(req)) {
    clearSessionCookies(res);
  }
  const response = new apiResponse(200, {}, 'Account deleted successfully.');
  return res.json(response);
});

export const getProfile = asyncHandler(async (req: Request, res: Response) => {
  const userId = req.user?.id;
  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: {
      id: true,
      name: true,
      lname: true,
      email: true,
      location: true,
      dob: true,
      mobileNumber: true,
      profileURL: true,
      authProvider: true,
    },
  });
  if (!user) {
    throw new apiError(404, 'User not found');
  }
  const response = new apiResponse(200, { user }, 'User profile fetched successfully.');
  return res.status(200).json(response);
});

export const loginWithGoogle = asyncHandler(async (req: Request, res: Response) => {
  const { idToken } = req.body;

  if (!idToken) {
    throw new apiError(400, "ID token is required");
  }

  const googleUser = await verifyGoogleToken(idToken);
  if (googleUser.emailVerified === false) {
    throw new apiError(401, "Google email is not verified");
  }

  const normalizedEmail = normalizeEmail(googleUser.email);
  let user = await findUserByEmail(normalizedEmail);

  if (!user) {
    user = await prisma.user.create({
      data: {
        email: normalizedEmail,
        name: googleUser.name,
        googleId: googleUser.googleId,
        authProvider: "GOOGLE",
      },
    });
  }

  if (user.authProvider == "LOCAL") {
    throw new apiError(400, `Please login using ${user.authProvider}`);
  }

  const jti = uuidv4();
  const accessToken = signAccessToken({ userId: user.id });
  const refreshToken = signRefreshToken({ userId: user.id, jti });

  await registerRefreshToken(user.id, jti, refreshToken);

  const session = deliverSession(req, res, { accessToken, refreshToken });
  const response = new apiResponse(200, { user: { id: user.id, email: user.email, name: user.name, lname: user.lname, profilePhoto: user.profileURL, authProvider: user.authProvider, phNumber: user.mobileNumber, dob: user.dob }, accessToken, ...session }, 'Login with Google successful.');
  return res.status(200).json(response);
}
);


export const inviteUser = asyncHandler(async (req: Request, res: Response) => {
  const { guestEmail } = req.body;
  const userId = req.user?.id;
  const user = await prisma.user.findUnique({ where: { id: userId } });
  if (!user) {
    throw new apiError(404, 'User not found');
  }
  if (!guestEmail) throw new apiError(400, 'Email is required to send an invite.');
  await sendTemplatedEmail({
    to: guestEmail,
    subject: "You're Invited to Join Heyllow! 🎉",
    templateName: "invite.html",
    variables: {
      appName: "Heyllow",
      signupUrl: FRONTEND_ORIGIN as string,
      inviterFirstName: user?.name as string,
      inviterLastName: user?.lname as string,
    },
  });
  const response = new apiResponse(200, {}, 'Invitation sent successfully.');
  return res.status(200).json(response);
});

export const searchUser = asyncHandler(async (req: Request, res: Response) => {
  const { email } = req.body;

  if (!email) throw new apiError(400, 'Email is required to search users.');

  const users = await prisma.user.findUnique({
    where: {
      email: email
    },
  });

  if (!users) {
    throw new apiError(404, 'User not found');
  }

  const isblocked = await prisma.userBlock.findFirst({
    where: {
      blockerId: users?.id,
      blockedId: req.user?.id
    }
  });

  if (isblocked) {
    throw new apiError(403, 'You have been blocked by this user.');
  }

  const blockedUser = await prisma.userBlock.findFirst({
    where: {
      blockerId: req.user?.id,
      blockedId: users?.id
    }
  });

  let isBlocked = false;
  if (blockedUser) {
    isBlocked = true;
  }

  const response = new apiResponse(200, {
    id: users.id,
    name: users.name,
    lname: users.lname,
    email: users.email,
    profileURL: users.profileURL,
    isBlocked
  }, 'Users fetched successfully.');
  return res.status(200).json(response);
});

export const feedback = asyncHandler(async (req: Request, res: Response) => {
  const userID = req.user?.id;
  const { title, details } = req.body;
  if (!title || !details) {
    throw new apiError(400, 'Subject and message are required for feedback.');
  }
  const id = uuidv4();
  await prisma.feedback.create({
    data: {
      id,
      userId: userID!,
      title,
      details,
    },
  });
  const response = new apiResponse(200, {}, 'Feedback submitted successfully.');
  return res.status(200).json(response);
});

export const blockUser = asyncHandler(async (req: Request, res: Response) => {
  const userId = req.user?.id;
  const { blockedUserId } = req.body;
  if (!blockedUserId) {
    throw new apiError(400, 'Blocked user ID is required.');
  }
  if (userId === blockedUserId) {
    throw new apiError(400, 'You cannot block yourself.');
  }
  const existingBlock = await prisma.userBlock.findFirst({
    where: {
      blockerId: userId,
      blockedId: blockedUserId,
    },
  });
  if (existingBlock) {
    throw new apiError(400, 'User is already blocked.');
  }
  await prisma.userBlock.create({
    data: {
      blockerId: userId!,
      blockedId: blockedUserId,
    },
  });
  await redis.sAdd(`blocked:${userId}`, blockedUserId);
  const response = new apiResponse(200, {}, 'User blocked successfully.');
  return res.status(200).json(response);
});

export const unblockUser = asyncHandler(async (req: Request, res: Response) => {
  const userId = req.user?.id;
  const { blockedUserId } = req.body;
  if (!userId) {
    throw new apiError(401, 'Unauthorized');
  }
  if (!blockedUserId) {
    throw new apiError(400, 'Blocked user ID is required.');
  }
  const existingBlock = await prisma.userBlock.findFirst({
    where: {
      blockerId: userId,
      blockedId: blockedUserId,
    },
  });
  if (!existingBlock) {
    throw new apiError(400, 'User is not blocked.');
  }
  await prisma.userBlock.delete({
    where: {
      blockerId_blockedId: {
        blockerId: userId,
        blockedId: blockedUserId,
      },
    },
  });
  await redis.sRem(`blocked:${userId}`, blockedUserId);
  const response = new apiResponse(200, {}, 'User unblocked successfully.');
  return res.status(200).json(response);
});

export const getBlockedUsers = asyncHandler(async (req: Request, res: Response) => {
  const userId = req.user?.id;
  if (!userId) {
    throw new apiError(401, 'Unauthorized');
  }
  const blockedUsers = await prisma.userBlock.findMany({
    where: {
      blockerId: req.user!.id
    },
    include: {
      blocked: {
        select: {
          id: true,
          name: true,
          lname: true,
          email: true,
          profileURL: true
        }
      }
    }
  });
  const response = new apiResponse(200, blockedUsers, 'Blocked users fetched successfully.');
  return res.status(200).json(response);
});

export const refreshAccessToken = asyncHandler(
  async (req: Request, res: Response) => {
    const oldRefreshToken = getRefreshTokenFromRequest(req);

    if (!oldRefreshToken) {
      throw new apiError(401, 'Refresh token missing');
    }

    let payload;
    try {
      payload = verifyRefreshToken(oldRefreshToken);
    } catch (error) {
      // An actually expired or malformed JWT cannot recover. Preserve the
      // existing cookie-clearing behavior for this case only; a concurrent
      // rotation must not erase the replacement cookies set by another request.
      if (!usesTokenSession(req)) clearSessionCookies(res);
      throw new apiError(401, 'Refresh token expired or invalid');
    }

    if (!payload?.userId || !payload?.jti) {
      throw new apiError(401, 'Invalid refresh token payload');
    }

    const newJti = uuidv4();
    const newAccessToken = signAccessToken({ userId: payload.userId });
    const newRefreshToken = signRefreshToken({ userId: payload.userId, jti: newJti });
    const rotated = await rotateRefreshToken(payload.userId, payload.jti, newJti, newRefreshToken);
    if (!rotated) throw new apiError(401, 'Session compromised or expired');

    const session = deliverSession(req, res, { accessToken: newAccessToken, refreshToken: newRefreshToken });

    return res.status(200).json(
      new apiResponse(200, { accessToken: newAccessToken, ...session }, 'Token refreshed successfully')
    );
  }
);
