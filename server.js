
require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const app = express();
app.set("trust proxy", 1);

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const MONGODB_URI = process.env.MONGODB_URI;
const PRODUCTION = process.env.NODE_ENV === "production";

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error("Set JWT_SECRET to a random secret of at least 32 characters.");
}

if (!MONGODB_URI) {
  throw new Error("MONGODB_URI is required.");
}

app.disable("x-powered-by");

app.use(helmet({ contentSecurityPolicy: false }));

app.use(cors({
  origin(origin, callback) {
    const allowed = (process.env.ALLOWED_ORIGINS || "")
      .split(",")
      .map(value => value.trim())
      .filter(Boolean);

    if (
      !origin ||
      allowed.includes(origin) ||
      (!PRODUCTION && allowed.length === 0)
    ) {
      return callback(null, true);
    }

    return callback(new Error("Origin is not allowed."));
  },
  credentials: true
}));

app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true, limit: "1mb" }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30
});

const otpLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5
});

const commentLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  message: {
    error: "Too many comments. Please try again later."
  }
});


/* =========================
   DATABASE MODELS
========================= */

const userSchema = new mongoose.Schema({
  name: {
    type: String,
    required: true,
    trim: true,
    minlength: 2,
    maxlength: 80
  },

  email: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    trim: true
  },

  mobile: {
    type: String,
    default: ""
  },

  state: {
    type: String,
    default: ""
  },

  city: {
    type: String,
    default: ""
  },

  pinCode: {
    type: String,
    default: ""
  },

  emailVerified: {
    type: Boolean,
    default: false
  },

  passwordHash: {
    type: String,
    required: true,
    select: false
  },

  role: {
    type: String,
    enum: ["student", "admin"],
    default: "student"
  },

  selectedExam: {
    type: String,
    default: ""
  },

  profilePhoto: {
    type: String,
    default: "",
    maxlength: 600000
  }

}, { timestamps: true });


const otpSchema = new mongoose.Schema({
  email: {
    type: String,
    required: true,
    lowercase: true,
    index: true
  },

  codeHash: {
    type: String,
    required: true
  },

  expiresAt: {
    type: Date,
    required: true,
    index: { expires: 0 }
  },

  attempts: {
    type: Number,
    default: 0
  },

  verifiedAt: {
    type: Date,
    default: null
  }

}, { timestamps: true });


const courseSchema = new mongoose.Schema({
  title: {
    type: String,
    required: true,
    trim: true
  },

  exam: {
    type: String,
    default: "General"
  },

  description: {
    type: String,
    default: ""
  },

  thumbnail: {
    type: String,
    default: ""
  },

  price: {
    type: Number,
    default: 0,
    min: 0
  },

  published: {
    type: Boolean,
    default: false
  },

  lessons: [{
    title: String,
    description: String,
    videoUrl: String,
    pdfUrl: String
  }]

}, { timestamps: true });


const testSchema = new mongoose.Schema({
  title: {
    type: String,
    required: true,
    trim: true
  },

  exam: {
    type: String,
    default: "General"
  },

  description: {
    type: String,
    default: ""
  },

  durationMinutes: {
    type: Number,
    default: 60,
    min: 1
  },

  totalMarks: {
    type: Number,
    default: 100,
    min: 0
  },

  published: {
    type: Boolean,
    default: false
  },

  questions: [{
    section: String,
    text: {
      type: String,
      required: true
    },
    options: [String],
    answerIndex: {
      type: Number,
      min: 0,
      max: 5
    },
    explanation: String,
    marks: {
      type: Number,
      default: 1
    },
    negativeMarks: {
      type: Number,
      default: 0
    }
  }]

}, { timestamps: true });


const attemptSchema = new mongoose.Schema({
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "User",
    required: true,
    index: true
  },

  testId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "Test"
  },

  exam: String,
  score: Number,
  maxScore: Number,
  attempted: Number,
  correct: Number,
  wrong: Number,
  skipped: Number,
  accuracy: Number,
  timeSpent: Number,

  answers: [mongoose.Schema.Types.Mixed],
  sectionStats: [mongoose.Schema.Types.Mixed],

  submittedAt: {
    type: Date,
    default: Date.now
  }

}, { timestamps: true });


const chatSchema = new mongoose.Schema({
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "User",
    required: true,
    index: true
  },

  message: {
    type: String,
    required: true,
    trim: true,
    maxlength: 2000
  },

  senderRole: {
    type: String,
    enum: ["student", "admin"],
    default: "student"
  },

  read: {
    type: Boolean,
    default: false
  }

}, { timestamps: true });


const notificationSchema = new mongoose.Schema({
  title: {
    type: String,
    required: true,
    maxlength: 120
  },

  message: {
    type: String,
    required: true,
    maxlength: 1000
  },

  type: {
    type: String,
    enum: ["course", "test", "general"],
    default: "general"
  },

  published: {
    type: Boolean,
    default: true
  }

}, { timestamps: true });


const User = mongoose.model("User", userSchema);
const EmailOTP = mongoose.model("EmailOTP", otpSchema);
const Course = mongoose.model("Course", courseSchema);
const Test = mongoose.model("Test", testSchema);
const Attempt = mongoose.model("Attempt", attemptSchema);
const ChatMessage = mongoose.model("ChatMessage", chatSchema);
const Notification = mongoose.model("Notification", notificationSchema);

/* =========================
   VIDEO COMMENT MODEL
========================= */

const videoCommentSchema = new mongoose.Schema({
  courseId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "Course",
    required: true,
    index: true
  },
  lessonId: {
    type: mongoose.Schema.Types.ObjectId,
    required: true,
    index: true
  },
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "User",
    required: true
  },
  message: {
    type: String,
    required: true,
    trim: true,
    maxlength: 1000
  }
}, { timestamps: true });

videoCommentSchema.index({
  courseId: 1,
  lessonId: 1,
  createdAt: -1
});

const VideoComment = mongoose.model(
  "VideoComment",
  videoCommentSchema
);

/* =========================
   COMMON FUNCTIONS
========================= */

const asyncRoute = fn =>
  (req, res, next) =>
    Promise.resolve(fn(req, res, next)).catch(next);

const validEmail = value =>
  /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(value || ""));

const otpHash = value =>
  crypto.createHash("sha256").update(String(value)).digest("hex");


function publicUser(user) {
  return {
    id: user._id,
    name: user.name,
    email: user.email,
    mobile: user.mobile,
    state: user.state,
    city: user.city,
    pinCode: user.pinCode,
    emailVerified: user.emailVerified,
    selectedExam: user.selectedExam,
    profilePhoto: user.profilePhoto || "",
    role: user.role
  };
}


function makeToken(user) {
  return jwt.sign(
    {
      sub: String(user._id),
      role: user.role
    },
    JWT_SECRET,
    { expiresIn: "7d" }
  );
}


/* =========================
   AUTH MIDDLEWARE
========================= */

const requireAuth = asyncRoute(async (req, res, next) => {
  const header = req.headers.authorization || "";

  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

  if (!token) {
    return res.status(401).json({
      error: "Login required."
    });
  }

  try {
    const payload = jwt.verify(token, JWT_SECRET);

    const user = await User.findById(payload.sub);

    if (!user) {
      return res.status(401).json({
        error: "Account not found."
      });
    }

    req.user = user;
    next();

  } catch {
    return res.status(401).json({
      error: "Login session expired. Please login again."
    });
  }
});


function requireAdmin(req, res, next) {
  if (req.user?.role !== "admin") {
    return res.status(403).json({
      error: "Admin access required."
    });
  }

  next();
}


/* =========================
   HEALTH CHECK
========================= */

app.get("/api/health", (req, res) => {
  res.json({
    status: "ok",
    app: "SELECTION ASTRA",
    mongodb:
      mongoose.connection.readyState === 1
        ? "connected"
        : "disconnected"
  });
});


/* =========================
   DEMO OTP
========================= */

app.post(
  "/api/auth/email/send-otp",
  otpLimiter,
  asyncRoute(async (req, res) => {

    const email = String(req.body.email || "")
      .trim()
      .toLowerCase();

    if (!validEmail(email)) {
      return res.status(400).json({
        error: "Enter a valid email address."
      });
    }

    if (await User.exists({ email })) {
      return res.status(409).json({
        error: "Email already registered. Please login."
      });
    }

    const code = String(
      crypto.randomInt(100000, 1000000)
    );

    await EmailOTP.deleteMany({ email });

    await EmailOTP.create({
      email,
      codeHash: otpHash(code),
      expiresAt: new Date(Date.now() + 10 * 60 * 1000)
    });

    res.json({
      success: true,
      message: "Demo verification code generated.",
      demoCode: code,
      expiresIn: 600
    });
  })
);


app.post(
  "/api/auth/email/verify-otp",
  otpLimiter,
  asyncRoute(async (req, res) => {

    const email = String(req.body.email || "")
      .trim()
      .toLowerCase();

    const code = String(req.body.code || "").trim();

    if (!validEmail(email) || !/^\d{6}$/.test(code)) {
      return res.status(400).json({
        error: "Enter a valid email and 6-digit code."
      });
    }

    const otp = await EmailOTP.findOne({ email })
      .sort({ createdAt: -1 });

    if (
      !otp ||
      otp.expiresAt <= new Date() ||
      otp.attempts >= 5
    ) {
      return res.status(400).json({
        error: "Code expired. Request a new code."
      });
    }

    if (otp.codeHash !== otpHash(code)) {
      otp.attempts += 1;
      await otp.save();

      return res.status(400).json({
        error: "Incorrect verification code."
      });
    }

    otp.verifiedAt = new Date();
    await otp.save();

    res.json({
      verified: true,
      message: "Demo verification successful."
    });
  })
);


/* =========================
   STUDENT REGISTER
========================= */

app.post(
  "/api/auth/register",
  authLimiter,
  asyncRoute(async (req, res) => {

    const body = req.body || {};

    const name = String(body.name || "").trim();
    const email = String(body.email || "")
      .trim()
      .toLowerCase();

    const password = String(body.password || "");
    const mobile = String(body.mobile || "").trim();

    if (name.length < 2) {
      return res.status(400).json({
        error: "Enter your full name."
      });
    }

    if (!validEmail(email)) {
      return res.status(400).json({
        error: "Enter a valid email."
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        error: "Password must be at least 8 characters."
      });
    }

    if (mobile && !/^[6-9]\d{9}$/.test(mobile)) {
      return res.status(400).json({
        error: "Enter a valid 10-digit mobile number."
      });
    }

    if (
      body.pinCode &&
      !/^\d{6}$/.test(String(body.pinCode))
    ) {
      return res.status(400).json({
        error: "Enter a valid PIN code."
      });
    }

    const verifiedOtp = await EmailOTP.findOne({
      email,
      verifiedAt: { $ne: null },
      expiresAt: { $gt: new Date() }
    });

    if (!verifiedOtp) {
      return res.status(403).json({
        error: "Complete demo verification before signup."
      });
    }

    if (await User.exists({ email })) {
      return res.status(409).json({
        error: "Email already registered."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const user = await User.create({
      name,
      email,
      mobile,
      state: String(body.state || ""),
      city: String(body.city || ""),
      pinCode: String(body.pinCode || ""),
      emailVerified: false,
      passwordHash
    });

    await EmailOTP.deleteMany({ email });

    res.status(201).json({
      token: makeToken(user),
      user: publicUser(user)
    });
  })
);


/* =========================
   STUDENT LOGIN
========================= */

app.post(
  "/api/auth/login",
  authLimiter,
  asyncRoute(async (req, res) => {

    const loginId = String(
      req.body.loginId || req.body.email || ""
    ).trim().toLowerCase();

    const password = String(req.body.password || "");

    if (!loginId || !password) {
      return res.status(400).json({
        error: "Enter login details."
      });
    }

    const query = loginId.includes("@")
      ? { email: loginId }
      : { mobile: loginId };

    const user = await User.findOne(query)
      .select("+passwordHash");

    if (
      !user ||
      !(await bcrypt.compare(password, user.passwordHash))
    ) {
      return res.status(401).json({
        error: "Incorrect login details."
      });
    }

    res.json({
      token: makeToken(user),
      user: publicUser(user)
    });
  })
);


/* =========================
   CURRENT USER
========================= */

app.get("/api/auth/me", requireAuth, (req, res) => {
  res.json({
    user: publicUser(req.user)
  });
});


/* =========================
   UPDATE PROFILE
========================= */

app.patch(
  "/api/profile",
  requireAuth,
  asyncRoute(async (req, res) => {

    const fields = [
      "name",
      "mobile",
      "state",
      "city",
      "pinCode",
      "selectedExam"
    ];

    fields.forEach(key => {
      if (req.body[key] !== undefined) {
        req.user[key] = String(req.body[key]).trim();
      }
    });

    if (req.user.name.length < 2) {
      return res.status(400).json({
        error: "Name is too short."
      });
    }

    if (
      req.user.mobile &&
      !/^[6-9]\d{9}$/.test(req.user.mobile)
    ) {
      return res.status(400).json({
        error: "Invalid mobile number."
      });
    }

    if (
      req.user.pinCode &&
      !/^\d{6}$/.test(req.user.pinCode)
    ) {
      return res.status(400).json({
        error: "Invalid PIN code."
      });
    }

    await req.user.save();

    res.json({
      user: publicUser(req.user)
    });
  })
);


/* =========================
   UPDATE PROFILE PHOTO
========================= */

app.patch(
  "/api/profile/photo",
  requireAuth,
  asyncRoute(async (req, res) => {

    const photo = req.body.profilePhoto;

    if (photo === "") {
      req.user.profilePhoto = "";
      await req.user.save();

      return res.json({
        success: true,
        user: publicUser(req.user)
      });
    }

    if (
      typeof photo !== "string" ||
      !/^data:image\/(jpeg|png|webp);base64,/.test(photo)
    ) {
      return res.status(400).json({
        error: "Invalid profile photo."
      });
    }

    if (photo.length > 600000) {
      return res.status(413).json({
        error: "Photo is too large. Please select a smaller image."
      });
    }

    req.user.profilePhoto = photo;
    await req.user.save();

    res.json({
      success: true,
      user: publicUser(req.user)
    });
  })
);


/* =========================
   COURSES
========================= */

app.get(
  "/api/courses",
  asyncRoute(async (req, res) => {

    const filter = {
      published: true
    };

    if (req.query.exam) {
      filter.exam = String(req.query.exam);
    }

    const courses = await Course.find(filter)
      .select("-lessons")
      .sort({ createdAt: -1 });

    res.json({ courses });
  })
);


app.get(
  "/api/courses/:id",
  asyncRoute(async (req, res) => {

    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({
        error: "Invalid course id."
      });
    }

    const course = await Course.findOne({
      _id: req.params.id,
      published: true
    });

    if (!course) {
      return res.status(404).json({
        error: "Course not found."
      });
    }

    res.json({ course });
  })
);


/* =========================
   TEST SERIES
========================= */

app.get(
  "/api/tests",
  asyncRoute(async (req, res) => {

    const filter = {
      published: true
    };

    if (req.query.exam) {
      filter.exam = String(req.query.exam);
    }

    const tests = await Test.find(filter)
      .select("-questions")
      .sort({ createdAt: -1 });

    res.json({ tests });
  })
);


app.get(
  "/api/tests/:id",
  asyncRoute(async (req, res) => {

    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({
        error: "Invalid test id."
      });
    }

    const test = await Test.findOne({
      _id: req.params.id,
      published: true
    });

    if (!test) {
      return res.status(404).json({
        error: "Test not found."
      });
    }

    const safe = test.toObject();

    safe.questions = safe.questions.map(question => {
      const { answerIndex, ...publicQuestion } = question;
      return publicQuestion;
    });

    res.json({ test: safe });
  })
);


/* =========================
   SAVE TEST ATTEMPT
========================= */

app.post(
  "/api/attempts",
  requireAuth,
  asyncRoute(async (req, res) => {

    const data = req.body || {};

    const attempt = await Attempt.create({
      userId: req.user._id,

      testId:
        data.testId &&
        mongoose.isValidObjectId(data.testId)
          ? data.testId
          : undefined,

      exam: String(data.exam || ""),
      score: Number(data.score || 0),
      maxScore: Number(data.maxScore || 0),
      attempted: Number(data.attempted || 0),
      correct: Number(data.correct || 0),
      wrong: Number(data.wrong || 0),
      skipped: Number(data.skipped || 0),
      accuracy: Number(data.accuracy || 0),
      timeSpent: Number(data.timeSpent || 0),

      answers: Array.isArray(data.answers)
        ? data.answers.slice(0, 300)
        : [],

      sectionStats: Array.isArray(data.sectionStats)
        ? data.sectionStats.slice(0, 20)
        : []
    });

    res.status(201).json({ attempt });
  })
);


app.get(
  "/api/attempts/me",
  requireAuth,
  asyncRoute(async (req, res) => {

    const attempts = await Attempt.find({
      userId: req.user._id
    })
      .sort({ submittedAt: -1 })
      .limit(50);

    res.json({ attempts });
  })
);


/* =========================
   NOTIFICATIONS
========================= */

app.get(
  "/api/notifications",
  asyncRoute(async (req, res) => {

    const notifications = await Notification.find({
      published: true
    })
      .sort({ createdAt: -1 })
      .limit(100);

    res.json({ notifications });
  })
);

/* =========================
   VIDEO COMMENTS
   STUDENT: ADD ONLY
   ADMIN/TEACHER: VIEW ONLY
========================= */

// Student adds a comment

app.post(
  "/api/courses/:courseId/lessons/:lessonId/comments",
  requireAuth,
  commentLimiter,
  asyncRoute(async (req, res) => {

    const { courseId, lessonId } = req.params;

    if (
      !mongoose.isValidObjectId(courseId) ||
      !mongoose.isValidObjectId(lessonId)
    ) {
      return res.status(400).json({
        error: "Invalid course or lesson ID."
      });
    }

    if (req.user.role !== "student") {
      return res.status(403).json({
        error: "Only students can submit comments."
      });
    }

    const message = String(
      req.body.message || ""
    ).trim();

    if (!message || message.length > 1000) {
      return res.status(400).json({
        error: "Comment must be 1–1000 characters."
      });
    }

    const course = await Course.findOne({
      _id: courseId,
      published: true
    }).select("lessons");

    if (!course) {
      return res.status(404).json({
        error: "Course not found."
      });
    }

    const lessonExists = course.lessons.some(
      lesson => String(lesson._id) === lessonId
    );

    if (!lessonExists) {
      return res.status(404).json({
        error: "Lesson not found."
      });
    }

    const comment = await VideoComment.create({
      courseId,
      lessonId,
      userId: req.user._id,
      message
    });

    res.status(201).json({
      success: true,
      message: "Comment submitted successfully."
    });
  })
);


// Only Admin/Teacher can view comments

app.get(
  "/api/admin/courses/:courseId/lessons/:lessonId/comments",
  requireAuth,
  requireAdmin,
  asyncRoute(async (req, res) => {

    const { courseId, lessonId } = req.params;

    if (
      !mongoose.isValidObjectId(courseId) ||
      !mongoose.isValidObjectId(lessonId)
    ) {
      return res.status(400).json({
        error: "Invalid course or lesson ID."
      });
    }

    const course = await Course.findById(courseId)
      .select("lessons");

    if (!course) {
      return res.status(404).json({
        error: "Course not found."
      });
    }

    const lessonExists = course.lessons.some(
      lesson => String(lesson._id) === lessonId
    );

    if (!lessonExists) {
      return res.status(404).json({
        error: "Lesson not found."
      });
    }

    const comments = await VideoComment.find({
      courseId,
      lessonId
    })
      .populate("userId", "name email profilePhoto")
      .sort({ createdAt: -1 })
      .limit(500);

    res.json({ comments });
  })
);


/* =========================
   STUDENT CHAT
========================= */

app.get(
  "/api/chat/messages",
  requireAuth,
  asyncRoute(async (req, res) => {

    const messages = await ChatMessage.find({
      userId: req.user._id
    })
      .sort({ createdAt: 1 })
      .limit(200);

    res.json({ messages });
  })
);


app.post(
  "/api/chat/messages",
  requireAuth,
  asyncRoute(async (req, res) => {

    const message = String(
      req.body.message || ""
    ).trim();

    if (!message || message.length > 2000) {
      return res.status(400).json({
        error: "Message must be 1–2000 characters."
      });
    }

    const saved = await ChatMessage.create({
      userId: req.user._id,
      message,
      senderRole: "student"
    });

    res.status(201).json({
      message: saved
    });
  })
);


/* =========================
   ADMIN LOGIN
========================= */

app.post(
  "/api/admin/login",
  authLimiter,
  asyncRoute(async (req, res) => {

    const email = String(req.body.email || "")
      .trim()
      .toLowerCase();

    const password = String(req.body.password || "");

    const adminEmail = String(
      process.env.ADMIN_EMAIL || ""
    ).trim().toLowerCase();

    const adminPassword = String(
      process.env.ADMIN_PASSWORD || ""
    );

    if (!adminEmail || !adminPassword) {
      return res.status(503).json({
        error: "Admin credentials are not configured."
      });
    }

    if (
      email !== adminEmail ||
      password !== adminPassword
    ) {
      return res.status(401).json({
        error: "Incorrect admin login details."
      });
    }

    let admin = await User.findOne({
      email: adminEmail
    });

    if (!admin) {
      admin = await User.create({
        name: "SELECTION ASTRA Admin",
        email: adminEmail,
        emailVerified: true,
        passwordHash: await bcrypt.hash(adminPassword, 12),
        role: "admin"
      });

    } else if (admin.role !== "admin") {
      admin.role = "admin";
      await admin.save();
    }

    res.json({
      token: makeToken(admin),
      user: publicUser(admin)
    });
  })
);


/* =========================
   ADMIN DASHBOARD
========================= */

app.get(
  "/api/admin/overview",
  requireAuth,
  requireAdmin,
  asyncRoute(async (req, res) => {

    const [
      students,
      courses,
      tests,
      attempts
    ] = await Promise.all([
      User.countDocuments({ role: "student" }),
      Course.countDocuments(),
      Test.countDocuments(),
      Attempt.countDocuments()
    ]);

    res.json({
      students,
      courses,
      tests,
      attempts
    });
  })
);


/* =========================
   ADMIN COURSE MANAGEMENT
========================= */

app.post(
  "/api/admin/courses",
  requireAuth,
  requireAdmin,
  asyncRoute(async (req, res) => {

    const course = await Course.create(
      req.body || {}
    );

    res.status(201).json({ course });
  })
);


app.patch(
  "/api/admin/courses/:id",
  requireAuth,
  requireAdmin,
  asyncRoute(async (req, res) => {

    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({
        error: "Invalid course id."
      });
    }

    const course = await Course.findByIdAndUpdate(
      req.params.id,
      req.body || {},
      {
        new: true,
        runValidators: true
      }
    );

    if (!course) {
      return res.status(404).json({
        error: "Course not found."
      });
    }

    res.json({ course });
  })
);


app.delete(
  "/api/admin/courses/:id",
  requireAuth,
  requireAdmin,
  asyncRoute(async (req, res) => {

    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({
        error: "Invalid course id."
      });
    }

    await Course.findByIdAndDelete(req.params.id);

    res.json({ success: true });
  })
);


app.get(
  "/api/admin/courses",
  requireAuth,
  requireAdmin,
  asyncRoute(async (req, res) => {
    const courses = await Course.find({})
      .sort({ createdAt: -1 });

    res.json({ courses });
  })
);


/* =========================
   ADMIN TEST MANAGEMENT
========================= */

app.post(
  "/api/admin/tests",
  requireAuth,
  requireAdmin,
  asyncRoute(async (req, res) => {

    const test = await Test.create(
      req.body || {}
    );

    res.status(201).json({ test });
  })
);


app.patch(
  "/api/admin/tests/:id",
  requireAuth,
  requireAdmin,
  asyncRoute(async (req, res) => {

    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({
        error: "Invalid test id."
      });
    }

    const test = await Test.findByIdAndUpdate(
      req.params.id,
      req.body || {},
      {
        new: true,
        runValidators: true
      }
    );

    if (!test) {
      return res.status(404).json({
        error: "Test not found."
      });
    }

    res.json({ test });
  })
);


app.delete(
  "/api/admin/tests/:id",
  requireAuth,
  requireAdmin,
  asyncRoute(async (req, res) => {

    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({
        error: "Invalid test id."
      });
    }

    await Test.findByIdAndDelete(req.params.id);

    res.json({ success: true });
  })
);


/* =========================
   FRONTEND STATIC FILES
========================= */

app.use(express.static(__dirname, {
  extensions: ["html"]
}));

app.use((req, res) => {
  res.status(404).json({
    error: "API route not found."
  });
});


/* =========================
   ERROR HANDLER
========================= */

app.use((err, req, res, next) => {
  console.error(err);

  res.status(err.status || 500).json({
    error: PRODUCTION
      ? "Server error. Please try again."
      : (err.message || "Server error.")
  });
});


/* =========================
   START SERVER
========================= */

async function start() {
  await mongoose.connect(MONGODB_URI);

  console.log(
    "SELECTION ASTRA: MongoDB connected."
  );

  app.listen(PORT, () => {
    console.log(
      `SELECTION ASTRA server listening on ${PORT}`
    );
  });
}

start().catch(error => {
  console.error(
    "Server startup failed:",
    error.message
  );

  process.exit(1);
});
