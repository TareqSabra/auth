import argon2 from "argon2";
import { prisma } from "@repo/database";
import { redis } from "../lib/redis";
import {
  signAccessToken,
  signRefreshToken,
  verifyRefreshToken,
} from "../lib/jwt";
import crypto from "crypto";

type RegisterInput = {
  email: string;
  password: string;
};

type LoginInput = {
  email: string;
  password: string;
};

function generateTokenId() {
  return crypto.randomUUID();
}

export async function register(user: RegisterInput) {
  try {
    const existingUser = await prisma.user.findUnique({
      where: { email: user.email },
    });
    if (existingUser) {
      throw new Error("User already exists");
    }
    const hashedPassword = await argon2.hash(user.password);
    const createdUser = await prisma.user.create({
      data: {
        email: user.email,
        password: hashedPassword,
      },
    });
    const refreshTokenId = generateTokenId();
    const accessToken = signAccessToken({
      sub: createdUser.id,
      email: createdUser.email,
    });
    const refreshToken = signRefreshToken({
      sub: createdUser.id,
      email: createdUser.email,
      jti: refreshTokenId,
    });
    await prisma.refreshToken.create({
      data: {
        id: refreshTokenId,
        userId: createdUser.id,
        tokenHash: await argon2.hash(refreshToken),
        expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
      },
    });

    return {
      user: createdUser,
      accessToken,
      refreshToken,
    };
  } catch (error) {
    throw error;
  }
}

export async function login(user: LoginInput) {
  try {
    const existingUser = await prisma.user.findUnique({
      where: { email: user.email },
    });
    if (!existingUser) {
      throw new Error("User not found");
    }
    const isValid = await argon2.verify(existingUser.password, user.password);
    if (!isValid) {
      throw new Error("Invalid login credentials");
    }
    const refreshTokenId = generateTokenId();
    const accessToken = signAccessToken({
      sub: existingUser.id,
      email: existingUser.email,
    });
    const refreshToken = signRefreshToken({
      sub: existingUser.id,
      email: existingUser.email,
      jti: refreshTokenId,
    });
    await prisma.refreshToken.create({
      data: {
        id: refreshTokenId,
        userId: existingUser.id,
        tokenHash: await argon2.hash(refreshToken),
        expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
      },
    });
    return {
      user: existingUser,
      accessToken,
      refreshToken,
    };
  } catch (error) {
    throw error;
  }
}

export async function refresh(token: string) {
  try {
    const payload = verifyRefreshToken(token) as any;
    const tokenId = payload.jti;
    const userId = payload.sub;
    const revoked = await redis.get(`revoked:${tokenId}`);
    if (revoked) {
      throw new Error("Token revoked");
    }
    const stored = await prisma.refreshToken.findUnique({
      where: { id: tokenId },
    });
    if (!stored) {
      throw new Error("Invalid refresh token");
    }
    const valid = await argon2.verify(stored.tokenHash, token);
    if (!valid) {
      throw new Error("Invalid refresh token");
    }
    if (!valid || stored.revoked) {
      throw new Error("Invalid refresh token");
    }
    const user = await prisma.user.findUnique({
      where: { id: userId },
    });
    if (!user) {
      throw new Error("User not found");
    }
    const accessToken = signAccessToken({
      sub: user.id,
      email: user.email,
    });
    return {
      user: {
        id: user.id,
        email: user.email,
      },
      accessToken,
    };
  } catch (error) {
    throw error;
  }
}

export async function logout(refreshTokenId: string) {
  try {
    await prisma.refreshToken.update({
      where: { id: refreshTokenId },
      data: { revoked: true },
    });
    await redis.set(`revoked:${refreshTokenId}`, "1", "EX", 60 * 60 * 24 * 7);
  } catch (error) {
    throw error;
  }
}
