import express from "express";
import crypto from "crypto";
import morgan from "morgan";
import cors from "cors";
import usersRouter from "./routes/user.routes.js"; // 예시 라우트
import errorMiddleware from "./middlewares/error.js";
import jwt from "jsonwebtoken";
import verifyToken from "./middlewares/verifyToken.js";
import pool from "./db.js";
import multer from "multer";
import path from "path";
import qs from "querystring";
import axios from "axios";
import dotenv from "dotenv";

import nodemailer from "nodemailer";

dotenv.config();

const app = express();

const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, "uploads/");
  },
  filename: function (req, file, cb) {
    const ext = path.extname(file.originalname);
    const basename = path.basename(file.originalname, ext);
    // 파일명-날짜.확장자 형태로 깔끔하게 저장!
    cb(null, `${basename}-${Date.now()}${ext}`);
  },
});

const upload = multer({ storage: storage });

const tokenReissue = async (req, res) => {
  try {
    const { refreshToken } = req.body; // body로 통일

    if (!refreshToken) {
      return res.status(401).json({ message: "Refresh token missing" });
    }

    jwt.verify(
      refreshToken,
      process.env.JWT_REFRESH_SECRET,
      async (err, decoded) => {
        if (err) {
          return res.status(401).json({ message: "Invalid refresh token" });
        }

        const { id } = decoded;

        // ✅ admin_users 테이블에서 관리자 확인
        const [rows] = await pool.query(
          `SELECT * FROM admin_users WHERE id = ?`,
          [id],
        );

        const admin = rows[0];
        if (!admin) {
          return res
            .status(404)
            .json({ message: "관리자 사용자를 찾을 수 없습니다." });
        }

        // ✅ Access Token 재발급
        const newAccessToken = jwt.sign(
          {
            id: admin.id,
            role: "admin",
          },
          process.env.JWT_ACCESS_SECRET,
          { expiresIn: "15m" },
        );

        return res.json({
          accessToken: newAccessToken,
        });
      },
    );
  } catch (e) {
    console.error("Token Reissue Error:", e);
    res.status(500).json({ message: "Server error" });
  }
};
// 공통 미들웨어
app.use(cors());
app.use(morgan("dev"));
app.use(express.json()); // JSON Body 파싱
app.use(express.urlencoded({ extended: true }));

const tokenVerify = async (req, res) => {
  try {
    const { accessToken, refreshToken } = req.body;

    let accessTokenValid = false;
    let refreshTokenValid = false;
    let adminInfo = null;

    // --------------------------
    // AccessToken 검사
    // --------------------------
    if (accessToken) {
      try {
        const decoded = jwt.verify(accessToken, process.env.JWT_ACCESS_SECRET);

        accessTokenValid = true;

        adminInfo = {
          id: decoded.id,
          role: decoded.role,
        };
      } catch (e) {
        accessTokenValid = false;
      }
    }

    // --------------------------
    // RefreshToken 검사
    // --------------------------
    if (refreshToken) {
      try {
        const decoded = jwt.verify(
          refreshToken,
          process.env.JWT_REFRESH_SECRET,
        );

        const [rows] = await pool.query(
          `SELECT id FROM admin_users WHERE id = ?`,
          [decoded.id],
        );

        if (rows.length > 0) {
          refreshTokenValid = true;

          if (!adminInfo) {
            adminInfo = {
              id: decoded.id,
              role: "admin",
            };
          }
        }
      } catch (e) {
        refreshTokenValid = false;
      }
    }

    return res.json({
      ok: accessTokenValid || refreshTokenValid,
      accessTokenValid,
      refreshTokenValid,
      admin: adminInfo,
    });
  } catch (e) {
    console.error(e);
    return res.status(500).json({
      ok: false,
      message: "Server Error",
    });
  }
};

app.post("/api/users/token/verify", tokenVerify);

app.post(
  "/api/news/write",
  verifyToken,
  upload.single("image"),
  async (req, res) => {
    try {
      const { title, contents } = req.body;

      if (!title || !contents) {
        return res.status(400).json({
          ok: false,
          message: "제목과 내용을 입력해주세요.",
        });
      }

      const imgUrl = req.file ? `/uploads/${req.file.filename}` : null;

      const [result] = await pool.query(
        `
      INSERT INTO news_lists
      (title, contents, img_url, created_at)
      VALUES (?, ?, ?, NOW())
      `,
        [title, contents, imgUrl],
      );

      return res.json({
        ok: true,
        message: "뉴스가 등록되었습니다.",
        id: result.insertId,
        img_url: imgUrl,
      });
    } catch (error) {
      console.error("뉴스 등록 오류:", error);
      return res.status(500).json({
        ok: false,
        message: "뉴스 등록 중 오류가 발생했습니다.",
      });
    }
  },
);
app.get("/api/news/list", async (req, res) => {
  try {
    let { page = 1, limit = 5 } = req.query;

    page = Number(page) || 1;
    limit = Number(limit) || 5;

    const offset = (page - 1) * limit;

    const [[countRow]] = await pool.query(`
      SELECT COUNT(*) AS total
      FROM news_lists
    `);

    const total = countRow.total;
    const totalPages = Math.ceil(total / limit);

    const [rows] = await pool.query(
      `
      SELECT
        id,
        title,
        contents,
        img_url,
        DATE_FORMAT(created_at, '%Y-%m-%d') AS created_at
      FROM news_lists
      ORDER BY id DESC
      LIMIT ? OFFSET ?
      `,
      [limit, offset],
    );

    return res.json({
      ok: true,
      list: rows,
      pagination: {
        page,
        limit,
        total,
        totalPages,
      },
    });
  } catch (error) {
    console.error("뉴스 목록 조회 오류:", error);
    return res.status(500).json({
      ok: false,
      message: "뉴스 목록 조회 중 오류가 발생했습니다.",
    });
  }
});

app.get("/api/news/detail", async (req, res) => {
  try {
    const { id } = req.query;

    if (!id) {
      return res.status(400).json({
        ok: false,
        message: "뉴스 ID가 없습니다.",
      });
    }

    const [rows] = await pool.query(
      `
      SELECT
        id,
        title,
        contents,
        img_url,
        DATE_FORMAT(created_at, '%Y-%m-%d') AS created_at
      FROM news_lists
      WHERE id = ?
      `,
      [id],
    );

    if (rows.length === 0) {
      return res.status(404).json({
        ok: false,
        message: "존재하지 않는 뉴스입니다.",
      });
    }

    return res.json({
      ok: true,
      data: rows[0],
    });
  } catch (error) {
    console.error("뉴스 상세 조회 오류:", error);

    return res.status(500).json({
      ok: false,
      message: "뉴스 상세 조회 중 오류가 발생했습니다.",
    });
  }
});

app.delete("/api/news", verifyToken, async (req, res) => {
  try {
    const { ids } = req.body || {};

    if (!Array.isArray(ids) || ids.length === 0) {
      return res.status(400).json({
        ok: false,
        message: "삭제할 뉴스를 선택해주세요.",
      });
    }

    const cleanIds = [
      ...new Set(
        ids
          .map((id) => Number(id))
          .filter((id) => Number.isInteger(id) && id > 0),
      ),
    ];

    if (cleanIds.length === 0) {
      return res.status(400).json({
        ok: false,
        message: "올바른 뉴스 ID가 없습니다.",
      });
    }

    const placeholders = cleanIds.map(() => "?").join(",");

    const [result] = await pool.query(
      `
      DELETE FROM news_lists
      WHERE id IN (${placeholders})
      `,
      cleanIds,
    );

    return res.json({
      ok: true,
      message: `${result.affectedRows}개의 뉴스가 삭제되었습니다.`,
      deletedCount: result.affectedRows,
    });
  } catch (error) {
    console.error("뉴스 삭제 오류:", error);

    return res.status(500).json({
      ok: false,
      message: "뉴스 삭제 중 오류가 발생했습니다.",
    });
  }
});

app.put(
  "/api/news/:id",
  verifyToken,
  upload.single("image"),
  async (req, res) => {
    try {
      const newsId = Number(req.params.id);
      const { title, contents } = req.body || {};

      if (!Number.isInteger(newsId) || newsId <= 0) {
        return res.status(400).json({
          ok: false,
          message: "올바른 뉴스 ID가 아닙니다.",
        });
      }

      if (!title || !title.trim()) {
        return res.status(400).json({
          ok: false,
          message: "제목을 입력해주세요.",
        });
      }

      if (!contents || !contents.trim()) {
        return res.status(400).json({
          ok: false,
          message: "내용을 입력해주세요.",
        });
      }

      const [newsRows] = await pool.query(
        `
        SELECT
          id,
          img_url
        FROM news_lists
        WHERE id = ?
        `,
        [newsId],
      );

      if (newsRows.length === 0) {
        return res.status(404).json({
          ok: false,
          message: "존재하지 않는 뉴스입니다.",
        });
      }

      const currentNews = newsRows[0];

      const nextImageUrl = req.file
        ? `/uploads/${req.file.filename}`
        : currentNews.img_url;

      await pool.query(
        `
        UPDATE news_lists
        SET
          title = ?,
          contents = ?,
          img_url = ?
        WHERE id = ?
        `,
        [title.trim(), contents.trim(), nextImageUrl || null, newsId],
      );

      const [updatedRows] = await pool.query(
        `
        SELECT
          id,
          title,
          contents,
          img_url,
          DATE_FORMAT(created_at, '%Y-%m-%d') AS created_at
        FROM news_lists
        WHERE id = ?
        `,
        [newsId],
      );

      return res.json({
        ok: true,
        message: "뉴스가 수정되었습니다.",
        data: updatedRows[0],
      });
    } catch (error) {
      console.error("뉴스 수정 오류:", error);

      return res.status(500).json({
        ok: false,
        message: "뉴스 수정 중 오류가 발생했습니다.",
      });
    }
  },
);

app.post("/api/contact", async (req, res) => {
  try {
    const { subject, email, content } = req.body || {};

    if (!subject?.trim()) {
      return res.status(400).json({
        ok: false,
        message: "제목을 입력해주세요.",
      });
    }

    if (!email?.trim()) {
      return res.status(400).json({
        ok: false,
        message: "이메일을 입력해주세요.",
      });
    }

    const emailRegex = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;

    if (!emailRegex.test(email.trim())) {
      return res.status(400).json({
        ok: false,
        message: "올바른 이메일 형식이 아닙니다.",
      });
    }

    if (!content?.trim()) {
      return res.status(400).json({
        ok: false,
        message: "본문을 입력해주세요.",
      });
    }

    const transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT),
      secure: false,
      requireTLS: true,
      auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS,
      },
    });

    await transporter.sendMail({
      from: `"The Jin Space 홈페이지" <${process.env.SMTP_USER}>`,
      to: process.env.CONTACT_RECEIVER || process.env.SMTP_USER,
      replyTo: email.trim(),
      subject: `[Contact] ${subject.trim()}`,
      html: `
        <h2>홈페이지 문의</h2>

        <table border="1" cellspacing="0" cellpadding="10" style="border-collapse:collapse;">
          <tr>
            <th align="left">제목</th>
            <td>${subject}</td>
          </tr>

          <tr>
            <th align="left">이메일</th>
            <td>${email}</td>
          </tr>

          <tr>
            <th align="left">내용</th>
            <td style="white-space:pre-wrap;">
              ${content}
            </td>
          </tr>
        </table>
      `,
    });

    return res.json({
      ok: true,
      message: "문의가 정상적으로 전송되었습니다.",
    });
  } catch (error) {
    console.error("메일 전송 오류:", {
      message: error.message,
      code: error.code,
      command: error.command,
      response: error.response,
      responseCode: error.responseCode,
    });

    return res.status(500).json({
      ok: false,
      message: "메일 전송에 실패했습니다.",
      errorCode: error.code || null,
    });
  }
});

// 헬스체크
app.get("/health", (req, res) => {
  res.json({ ok: true, now: new Date().toISOString(), test: "잘 되었음" });
});
app.post("/api/users/token/reissue", tokenReissue);

// 예시 라우트(원하시는 테이블 라우터로 교체/추가)
app.use("/api/users", usersRouter);

app.use("/uploads", express.static("uploads"));

// 404 핸들러
app.use((req, res, next) => {
  res.status(404).json({ message: "Not Found" });
});

// 에러 핸들러
app.use(errorMiddleware);

export default app;
