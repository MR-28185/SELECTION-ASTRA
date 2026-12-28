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
app.disable("x-powered-by");

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET || "";
const MONGODB_URI = process.env.MONGODB_URI || "";
const PRODUCTION = process.env.NODE_ENV === "production";

if (JWT_SECRET.length < 32) throw new Error("Set JWT_SECRET to a random secret of at least 32 characters.");
if (!MONGODB_URI) throw new Error("MONGODB_URI is required.");

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({
  origin(origin, callback) {
    const allowed = (process.env.ALLOWED_ORIGINS || "").split(",").map(v => v.trim()).filter(Boolean);
    if (!origin || allowed.includes(origin) || (!PRODUCTION && allowed.length === 0)) return callback(null, true);
    return callback(new Error("Origin is not allowed."));
  },
  credentials: true
}));
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true, limit: "1mb" }));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
const otpLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 5, standardHeaders: true, legacyHeaders: false });
const commentLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, message: { error: "Too many comments. Please try again later." } });
const submitLimiter = rateLimit({ windowMs: 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false });

const asyncRoute = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const validEmail = value => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(value || ""));
const hash = value => crypto.createHash("sha256").update(String(value)).digest("hex");
const isId = value => mongoose.isValidObjectId(value);
const asText = (v, max = 5000) => String(v ?? "").trim().slice(0, max);
const isAdmin = user => user && user.role === "admin";

/* ========================= DATABASE MODELS ========================= */
const userSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true, minlength: 2, maxlength: 80 },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  mobile: { type: String, default: "" }, state: { type: String, default: "" }, city: { type: String, default: "" }, pinCode: { type: String, default: "" },
  emailVerified: { type: Boolean, default: false }, passwordHash: { type: String, required: true, select: false },
  role: { type: String, enum: ["student", "admin", "teacher"], default: "student" }, selectedExam: { type: String, default: "" },
  profilePhoto: { type: String, default: "", maxlength: 600000 }, status: { type: String, enum: ["active", "blocked"], default: "active" }
}, { timestamps: true });

const otpSchema = new mongoose.Schema({
  email: { type: String, required: true, lowercase: true, index: true }, codeHash: { type: String, required: true },
  expiresAt: { type: Date, required: true, index: { expires: 0 } }, attempts: { type: Number, default: 0 }, verifiedAt: { type: Date, default: null }
}, { timestamps: true });

const lessonSchema = new mongoose.Schema({
  title: { type: String, required: true, maxlength: 180 }, description: { type: String, default: "", maxlength: 2000 },
  videoUrl: { type: String, default: "" }, pdfUrl: { type: String, default: "" }, durationMinutes: { type: Number, default: 0, min: 0 }, isFreePreview: { type: Boolean, default: false }, order: { type: Number, default: 0 }
}, { _id: true });
const courseSchema = new mongoose.Schema({
  title: { type: String, required: true, trim: true, maxlength: 180 }, exam: { type: String, default: "General", index: true },
  description: { type: String, default: "", maxlength: 5000 }, thumbnail: { type: String, default: "" },
  price: { type: Number, default: 0, min: 0 }, accessDays: { type: Number, default: 0, min: 0 },
  published: { type: Boolean, default: false, index: true }, lessons: [lessonSchema]
}, { timestamps: true });

const questionSchema = new mongoose.Schema({
  section: { type: String, default: "General" },
  text: { type: mongoose.Schema.Types.Mixed, required: true },
  options: { type: [mongoose.Schema.Types.Mixed], default: [] },
  answerIndex: { type: Number, min: 0, max: 9 },
  explanation: { type: mongoose.Schema.Types.Mixed, default: "" },
  marks: { type: Number, default: 1, min: 0 }, negativeMarks: { type: Number, default: 0, min: 0 },
  imageUrl: { type: String, default: "" }, difficulty: { type: String, default: "medium" }, source: { type: String, default: "" }
}, { _id: true });
const testSchema = new mongoose.Schema({
  title: { type: String, required: true, trim: true, maxlength: 180 }, exam: { type: String, default: "General", index: true },
  description: { type: String, default: "", maxlength: 5000 }, category: { type: String, default: "mock" },
  durationMinutes: { type: Number, default: 60, min: 1 }, totalMarks: { type: Number, default: 100, min: 0 },
  price: { type: Number, default: 0, min: 0 }, accessDays: { type: Number, default: 0, min: 0 },
  positiveMarks: { type: Number, default: 1, min: 0 }, negativeMarks: { type: Number, default: 0, min: 0 },
  published: { type: Boolean, default: false, index: true }, questions: [questionSchema]
}, { timestamps: true });

const attemptSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
  testId: { type: mongoose.Schema.Types.ObjectId, ref: "Test", required: true, index: true }, exam: String,
  score: Number, maxScore: Number, attempted: Number, correct: Number, wrong: Number, skipped: Number, accuracy: Number, timeSpent: Number,
  answers: [mongoose.Schema.Types.Mixed], sectionStats: [mongoose.Schema.Types.Mixed], submittedAt: { type: Date, default: Date.now }
}, { timestamps: true });

const testSessionSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
  testId: { type: mongoose.Schema.Types.ObjectId, ref: "Test", required: true, index: true },
  startedAt: { type: Date, default: Date.now }, expiresAt: { type: Date, required: true, index: true },
  submittedAt: { type: Date, default: null }, status: { type: String, enum: ["active", "submitted", "expired"], default: "active" }
}, { timestamps: true });

const accessGrantSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
  resourceType: { type: String, enum: ["course", "test", "batch"], required: true },
  resourceId: { type: mongoose.Schema.Types.ObjectId, required: true },
  status: { type: String, enum: ["approved", "revoked"], default: "approved" },
  approvedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User" }, approvedAt: Date, expiresAt: Date, note: { type: String, default: "" }
}, { timestamps: true });
accessGrantSchema.index({ userId: 1, resourceType: 1, resourceId: 1 }, { unique: true });

const purchaseRequestSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
  resourceType: { type: String, enum: ["course", "test", "batch"], required: true }, resourceId: { type: mongoose.Schema.Types.ObjectId, required: true },
  amount: { type: Number, default: 0 }, paymentReference: { type: String, default: "", maxlength: 120 },
  note: { type: String, default: "", maxlength: 1000 }, status: { type: String, enum: ["pending", "approved", "rejected"], default: "pending", index: true },
  reviewedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User" }, reviewedAt: Date
}, { timestamps: true });

const batchSchema = new mongoose.Schema({
  title: { type: String, required: true, maxlength: 180 }, exam: { type: String, default: "General" }, description: { type: String, default: "" },
  thumbnail: { type: String, default: "" }, price: { type: Number, default: 0, min: 0 }, accessDays: { type: Number, default: 0, min: 0 },
  courseIds: [{ type: mongoose.Schema.Types.ObjectId, ref: "Course" }], published: { type: Boolean, default: false, index: true }, startDate: Date, endDate: Date
}, { timestamps: true });

const liveClassSchema = new mongoose.Schema({
  title: { type: String, required: true, maxlength: 180 }, batchId: { type: mongoose.Schema.Types.ObjectId, ref: "Batch" },
  description: { type: String, default: "" }, scheduledAt: { type: Date, required: true }, durationMinutes: { type: Number, default: 60 },
  meetingUrl: { type: String, default: "" }, status: { type: String, enum: ["scheduled", "live", "completed", "cancelled"], default: "scheduled" }, published: { type: Boolean, default: false }
}, { timestamps: true });

const notificationSchema = new mongoose.Schema({
  title: { type: String, required: true, maxlength: 120 }, message: { type: String, required: true, maxlength: 1000 },
  type: { type: String, enum: ["course", "test", "general", "live", "payment"], default: "general" }, published: { type: Boolean, default: true, index: true },
  targetRole: { type: String, enum: ["all", "student", "teacher"], default: "all" }
}, { timestamps: true });
const notificationReadSchema = new mongoose.Schema({ notificationId: { type: mongoose.Schema.Types.ObjectId, ref: "Notification", required: true }, userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true }, readAt: Date });
notificationReadSchema.index({ notificationId: 1, userId: 1 }, { unique: true });

const chatSchema = new mongoose.Schema({ userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true }, message: { type: String, required: true, trim: true, maxlength: 2000 }, senderRole: { type: String, enum: ["student", "admin", "teacher"], default: "student" }, read: { type: Boolean, default: false } }, { timestamps: true });
const videoCommentSchema = new mongoose.Schema({ courseId: { type: mongoose.Schema.Types.ObjectId, ref: "Course", required: true, index: true }, lessonId: { type: mongoose.Schema.Types.ObjectId, required: true, index: true }, userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true }, message: { type: String, required: true, trim: true, maxlength: 1000 } }, { timestamps: true });
videoCommentSchema.index({ courseId: 1, lessonId: 1, createdAt: -1 });
const doubtSchema = new mongoose.Schema({ userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true }, courseId: mongoose.Schema.Types.ObjectId, lessonId: mongoose.Schema.Types.ObjectId, message: { type: String, required: true, maxlength: 2000 }, reply: { type: String, default: "" }, status: { type: String, enum: ["open", "answered", "closed"], default: "open" } }, { timestamps: true });
const studyMaterialSchema = new mongoose.Schema({ title: { type: String, required: true, maxlength: 180 }, exam: { type: String, default: "General" }, subject: { type: String, default: "" }, description: { type: String, default: "" }, pdfUrl: { type: String, required: true }, price: { type: Number, default: 0, min: 0 }, published: { type: Boolean, default: false } }, { timestamps: true });
const dailyQuizSchema = new mongoose.Schema({ title: { type: String, required: true }, exam: { type: String, default: "General" }, date: { type: Date, default: Date.now }, questions: [questionSchema], published: { type: Boolean, default: false } }, { timestamps: true });
const lessonProgressSchema = new mongoose.Schema({ userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true }, courseId: { type: mongoose.Schema.Types.ObjectId, ref: "Course", required: true }, lessonId: { type: mongoose.Schema.Types.ObjectId, required: true }, progressPercent: { type: Number, default: 0, min: 0, max: 100 }, lastPositionSeconds: { type: Number, default: 0, min: 0 }, completed: { type: Boolean, default: false }, completedAt: Date }, { timestamps: true });
lessonProgressSchema.index({ userId: 1, courseId: 1, lessonId: 1 }, { unique: true });
const attendanceSchema = new mongoose.Schema({ userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true }, liveClassId: { type: mongoose.Schema.Types.ObjectId, ref: "LiveClass", required: true }, joinedAt: { type: Date, default: Date.now } }, { timestamps: true });
attendanceSchema.index({ userId: 1, liveClassId: 1 }, { unique: true });

const User = mongoose.model("User", userSchema);
const EmailOTP = mongoose.model("EmailOTP", otpSchema);
const Course = mongoose.model("Course", courseSchema);
const Test = mongoose.model("Test", testSchema);
const Attempt = mongoose.model("Attempt", attemptSchema);
const TestSession = mongoose.model("TestSession", testSessionSchema);
const AccessGrant = mongoose.model("AccessGrant", accessGrantSchema);
const PurchaseRequest = mongoose.model("PurchaseRequest", purchaseRequestSchema);
const Batch = mongoose.model("Batch", batchSchema);
const LiveClass = mongoose.model("LiveClass", liveClassSchema);
const Notification = mongoose.model("Notification", notificationSchema);
const NotificationRead = mongoose.model("NotificationRead", notificationReadSchema);
const ChatMessage = mongoose.model("ChatMessage", chatSchema);
const VideoComment = mongoose.model("VideoComment", videoCommentSchema);
const Doubt = mongoose.model("Doubt", doubtSchema);
const StudyMaterial = mongoose.model("StudyMaterial", studyMaterialSchema);
const DailyQuiz = mongoose.model("DailyQuiz", dailyQuizSchema);
const LessonProgress = mongoose.model("LessonProgress", lessonProgressSchema);
const Attendance = mongoose.model("Attendance", attendanceSchema);

/* ========================= AUTH / ACCESS HELPERS ========================= */
function publicUser(user) {
  return { id: user._id, name: user.name, email: user.email, mobile: user.mobile, state: user.state, city: user.city, pinCode: user.pinCode, emailVerified: user.emailVerified, selectedExam: user.selectedExam, profilePhoto: user.profilePhoto || "", role: user.role, status: user.status };
}
function makeToken(user) { return jwt.sign({ sub: String(user._id), role: user.role }, JWT_SECRET, { expiresIn: "7d" }); }
const requireAuth = asyncRoute(async (req, res, next) => {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!token) return res.status(401).json({ error: "Login required." });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const user = await User.findById(payload.sub);
    if (!user || user.status === "blocked") return res.status(401).json({ error: "Account unavailable. Please contact support." });
    req.user = user; next();
  } catch { return res.status(401).json({ error: "Login session expired. Please login again." }); }
});
function requireAdmin(req, res, next) { if (!isAdmin(req.user)) return res.status(403).json({ error: "Admin access required." }); next(); }
function requireStaff(req, res, next) { if (!req.user || !["admin", "teacher"].includes(req.user.role)) return res.status(403).json({ error: "Staff access required." }); next(); }
async function hasAccess(user, type, resource) {
  if (Number(resource.price || 0) <= 0) return true;
  if (!user) return false;
  if (isAdmin(user)) return true;
  const grant = await AccessGrant.findOne({ userId: user._id, resourceType: type, resourceId: resource._id, status: "approved", $or: [{ expiresAt: null }, { expiresAt: { $gt: new Date() } }] });
  return !!grant;
}
async function optionalUser(req) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ")) return null;
  try { const p = jwt.verify(header.slice(7), JWT_SECRET); const u = await User.findById(p.sub); return u && u.status !== "blocked" ? u : null; } catch { return null; }
}
function publicQuestion(q) {
  const obj = q.toObject ? q.toObject() : { ...q };
  delete obj.answerIndex;
  return obj;
}
function safeCourse(course, includeLessonLinks = false) {
  const obj = course.toObject ? course.toObject() : { ...course };
  if (!includeLessonLinks) obj.lessons = (obj.lessons || []).map(l => ({ _id: l._id, title: l.title, description: l.description, durationMinutes: l.durationMinutes, isFreePreview: l.isFreePreview, order: l.order, hasVideo: !!l.videoUrl, hasPdf: !!l.pdfUrl }));
  return obj;
}
function safeTest(test) {
  const obj = test.toObject ? test.toObject() : { ...test };
  obj.questions = (obj.questions || []).map(publicQuestion);
  return obj;
}

/* ========================= HEALTH ========================= */
app.get("/api/health", (req, res) => res.json({ status: "ok", app: "SELECTION ASTRA", mongodb: mongoose.connection.readyState === 1 ? "connected" : "disconnected" }));

/* ========================= AUTH ========================= */
app.post("/api/auth/email/send-otp", otpLimiter, asyncRoute(async (req, res) => {
  const email = asText(req.body.email, 254).toLowerCase();
  if (!validEmail(email)) return res.status(400).json({ error: "Enter a valid email address." });
  if (await User.exists({ email })) return res.status(409).json({ error: "Email already registered. Please login." });
  const code = String(crypto.randomInt(100000, 1000000));
  await EmailOTP.deleteMany({ email });
  await EmailOTP.create({ email, codeHash: hash(code), expiresAt: new Date(Date.now() + 10 * 60 * 1000) });
  // Demo OTP only: configure a verified email sender before public launch.
  res.json({ success: true, message: "Demo verification code generated.", demoCode: code, expiresIn: 600 });
}));
app.post("/api/auth/email/verify-otp", otpLimiter, asyncRoute(async (req, res) => {
  const email = asText(req.body.email, 254).toLowerCase(); const code = asText(req.body.code, 6);
  if (!validEmail(email) || !/^\d{6}$/.test(code)) return res.status(400).json({ error: "Enter a valid email and 6-digit code." });
  const otp = await EmailOTP.findOne({ email }).sort({ createdAt: -1 });
  if (!otp || otp.expiresAt <= new Date() || otp.attempts >= 5) return res.status(400).json({ error: "Code expired. Request a new code." });
  if (otp.codeHash !== hash(code)) { otp.attempts += 1; await otp.save(); return res.status(400).json({ error: "Incorrect verification code." }); }
  otp.verifiedAt = new Date(); await otp.save(); res.json({ verified: true, message: "Demo verification successful." });
}));
app.post("/api/auth/register", authLimiter, asyncRoute(async (req, res) => {
  const b = req.body || {}; const name = asText(b.name, 80); const email = asText(b.email, 254).toLowerCase(); const password = String(b.password || "");
  const mobile = asText(b.mobile, 10); const pinCode = asText(b.pinCode, 6);
  if (name.length < 2) return res.status(400).json({ error: "Enter your full name." });
  if (!validEmail(email)) return res.status(400).json({ error: "Enter a valid email." });
  if (password.length < 8 || password.length > 100) return res.status(400).json({ error: "Password must be 8–100 characters." });
  if (mobile && !/^[6-9]\d{9}$/.test(mobile)) return res.status(400).json({ error: "Enter a valid 10-digit mobile number." });
  if (pinCode && !/^\d{6}$/.test(pinCode)) return res.status(400).json({ error: "Enter a valid PIN code." });
  const verified = await EmailOTP.findOne({ email, verifiedAt: { $ne: null }, expiresAt: { $gt: new Date() } });
  if (!verified) return res.status(403).json({ error: "Complete demo verification before signup." });
  if (await User.exists({ email })) return res.status(409).json({ error: "Email already registered." });
  const user = await User.create({ name, email, mobile, state: asText(b.state, 80), city: asText(b.city, 80), pinCode, selectedExam: asText(b.selectedExam, 100), passwordHash: await bcrypt.hash(password, 12) });
  await EmailOTP.deleteMany({ email }); res.status(201).json({ token: makeToken(user), user: publicUser(user) });
}));
app.post("/api/auth/login", authLimiter, asyncRoute(async (req, res) => {
  const loginId = asText(req.body.loginId || req.body.email, 254).toLowerCase(); const password = String(req.body.password || "");
  if (!loginId || !password) return res.status(400).json({ error: "Enter login details." });
  const user = await User.findOne(loginId.includes("@") ? { email: loginId } : { mobile: loginId }).select("+passwordHash");
  if (!user || user.status === "blocked" || !(await bcrypt.compare(password, user.passwordHash))) return res.status(401).json({ error: "Incorrect login details or account unavailable." });
  res.json({ token: makeToken(user), user: publicUser(user) });
}));
app.get("/api/auth/me", requireAuth, (req, res) => res.json({ user: publicUser(req.user) }));
app.post("/api/auth/logout", requireAuth, (req, res) => res.json({ success: true, message: "Remove the saved token on this device to finish logout." }));
app.patch("/api/profile", requireAuth, asyncRoute(async (req, res) => {
  const b = req.body || {};
  for (const key of ["name", "mobile", "state", "city", "pinCode", "selectedExam"]) if (b[key] !== undefined) req.user[key] = asText(b[key], key === "name" ? 80 : 100);
  if (req.user.name.length < 2) return res.status(400).json({ error: "Name is too short." });
  if (req.user.mobile && !/^[6-9]\d{9}$/.test(req.user.mobile)) return res.status(400).json({ error: "Invalid mobile number." });
  if (req.user.pinCode && !/^\d{6}$/.test(req.user.pinCode)) return res.status(400).json({ error: "Invalid PIN code." });
  await req.user.save(); res.json({ user: publicUser(req.user) });
}));
app.patch("/api/profile/photo", requireAuth, asyncRoute(async (req, res) => {
  const photo = req.body.profilePhoto;
  if (photo === "") req.user.profilePhoto = "";
  else if (typeof photo !== "string" || !/^data:image\/(jpeg|png|webp);base64,/.test(photo) || photo.length > 600000) return res.status(400).json({ error: "Invalid or oversized profile photo." });
  else req.user.profilePhoto = photo;
  await req.user.save(); res.json({ success: true, user: publicUser(req.user) });
}));
app.post("/api/auth/change-password", requireAuth, asyncRoute(async (req, res) => {
  const current = String(req.body.currentPassword || ""); const next = String(req.body.newPassword || "");
  const user = await User.findById(req.user._id).select("+passwordHash");
  if (!current || !(await bcrypt.compare(current, user.passwordHash))) return res.status(400).json({ error: "Current password is incorrect." });
  if (next.length < 8 || next.length > 100) return res.status(400).json({ error: "New password must be 8–100 characters." });
  user.passwordHash = await bcrypt.hash(next, 12); await user.save(); res.json({ success: true, message: "Password updated. Login again on other devices." });
}));

/* ========================= EXAMS / COURSES / LESSON ACCESS ========================= */
app.get("/api/exams", asyncRoute(async (req, res) => {
  const [courses, tests, batches] = await Promise.all([Course.distinct("exam", { published: true }), Test.distinct("exam", { published: true }), Batch.distinct("exam", { published: true })]);
  res.json({ exams: [...new Set([...courses, ...tests, ...batches].filter(Boolean))].sort() });
}));
app.get("/api/courses", asyncRoute(async (req, res) => {
  const filter = { published: true }; if (req.query.exam) filter.exam = asText(req.query.exam, 100);
  const courses = await Course.find(filter).select("-lessons.videoUrl -lessons.pdfUrl").sort({ createdAt: -1 });
  res.json({ courses: courses.map(c => safeCourse(c, false)) });
}));
app.get("/api/courses/:id", asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid course id." });
  const course = await Course.findOne({ _id: req.params.id, published: true });
  if (!course) return res.status(404).json({ error: "Course not found." });
  res.json({ course: safeCourse(course, false) });
}));
app.get("/api/my-courses", requireAuth, asyncRoute(async (req, res) => {
  const grants = await AccessGrant.find({ userId: req.user._id, resourceType: "course", status: "approved", $or: [{ expiresAt: null }, { expiresAt: { $gt: new Date() } }] }).select("resourceId");
  const ids = grants.map(g => g.resourceId);
  const courses = await Course.find({ published: true, $or: [{ price: { $lte: 0 } }, { _id: { $in: ids } }] }).select("-lessons.videoUrl -lessons.pdfUrl").sort({ createdAt: -1 });
  res.json({ courses: courses.map(c => safeCourse(c, false)) });
}));
app.get("/api/courses/:id/access", requireAuth, asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid course id." });
  const course = await Course.findOne({ _id: req.params.id, published: true });
  if (!course) return res.status(404).json({ error: "Course not found." });
  const allowed = await hasAccess(req.user, "course", course);
  if (!allowed) return res.status(403).json({ error: "Course access pending. Please request approval." });
  res.json({ access: true, course: safeCourse(course, true) });
}));
app.get("/api/courses/:courseId/lessons/:lessonId", requireAuth, asyncRoute(async (req, res) => {
  if (!isId(req.params.courseId) || !isId(req.params.lessonId)) return res.status(400).json({ error: "Invalid course or lesson id." });
  const course = await Course.findOne({ _id: req.params.courseId, published: true });
  if (!course) return res.status(404).json({ error: "Course not found." });
  const lesson = course.lessons.id(req.params.lessonId); if (!lesson) return res.status(404).json({ error: "Lesson not found." });
  const allowed = lesson.isFreePreview || await hasAccess(req.user, "course", course);
  if (!allowed) return res.status(403).json({ error: "This lesson requires approved course access." });
  res.json({ lesson: { _id: lesson._id, title: lesson.title, description: lesson.description, videoUrl: lesson.videoUrl, pdfUrl: lesson.pdfUrl, durationMinutes: lesson.durationMinutes } });
}));

/* ========================= BATCHES / LIVE CLASSES ========================= */
app.get("/api/batches", asyncRoute(async (req, res) => {
  const filter = { published: true }; if (req.query.exam) filter.exam = asText(req.query.exam, 100);
  const batches = await Batch.find(filter).select("-courseIds").sort({ createdAt: -1 }); res.json({ batches });
}));
app.get("/api/batches/:id", asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid batch id." });
  const batch = await Batch.findOne({ _id: req.params.id, published: true }); if (!batch) return res.status(404).json({ error: "Batch not found." });
  res.json({ batch: { ...batch.toObject(), courseIds: undefined } });
}));
app.get("/api/batches/:id/access", requireAuth, asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid batch id." });
  const batch = await Batch.findOne({ _id: req.params.id, published: true }); if (!batch) return res.status(404).json({ error: "Batch not found." });
  if (!(await hasAccess(req.user, "batch", batch))) return res.status(403).json({ error: "Batch access pending approval." });
  const courses = await Course.find({ _id: { $in: batch.courseIds }, published: true }).select("-lessons.videoUrl -lessons.pdfUrl");
  res.json({ access: true, batch, courses: courses.map(c => safeCourse(c, false)) });
}));
app.get("/api/my-batches", requireAuth, asyncRoute(async (req, res) => {
  const grants = await AccessGrant.find({ userId: req.user._id, resourceType: "batch", status: "approved", $or: [{ expiresAt: null }, { expiresAt: { $gt: new Date() } }] }).select("resourceId");
  const ids = grants.map(g => g.resourceId);
  const batches = await Batch.find({ published: true, $or: [{ price: { $lte: 0 } }, { _id: { $in: ids } }] }).sort({ createdAt: -1 });
  res.json({ batches });
}));
app.get("/api/live-classes", requireAuth, asyncRoute(async (req, res) => {
  const list = await LiveClass.find({ published: true }).sort({ scheduledAt: 1 }).limit(100);
  const visible = [];
  for (const item of list) {
    if (!item.batchId) visible.push({ ...item.toObject(), meetingUrl: "" });
    else { const batch = await Batch.findById(item.batchId); if (batch && await hasAccess(req.user, "batch", batch)) visible.push({ ...item.toObject(), meetingUrl: item.meetingUrl }); }
  }
  res.json({ liveClasses: visible });
}));
app.post("/api/live-classes/:id/attendance", requireAuth, asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid live class id." });
  const live = await LiveClass.findOne({ _id: req.params.id, published: true });
  if (!live) return res.status(404).json({ error: "Live class not found." });
  if (live.batchId) { const batch = await Batch.findById(live.batchId); if (!batch || !(await hasAccess(req.user, "batch", batch))) return res.status(403).json({ error: "Approved batch access required." }); }
  const attendance = await Attendance.findOneAndUpdate({ userId: req.user._id, liveClassId: live._id }, { $setOnInsert: { joinedAt: new Date() } }, { upsert: true, new: true });
  res.json({ success: true, attendance });
}));
app.post("/api/live-classes/:id/join", requireAuth, asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid live class id." });
  const live = await LiveClass.findOne({ _id: req.params.id, published: true }); if (!live) return res.status(404).json({ error: "Live class not found." });
  if (live.batchId) { const batch = await Batch.findById(live.batchId); if (!batch || !(await hasAccess(req.user, "batch", batch))) return res.status(403).json({ error: "Approved batch access required." }); }
  if (live.status === "cancelled") return res.status(409).json({ error: "This class was cancelled." });
  res.json({ allowed: true, meetingUrl: live.meetingUrl, liveClass: { id: live._id, title: live.title, scheduledAt: live.scheduledAt, status: live.status } });
}));

/* ========================= TEST SERIES / SERVER-SIDE GRADING ========================= */
app.post("/api/courses/:courseId/lessons/:lessonId/progress", requireAuth, asyncRoute(async (req, res) => {
  const { courseId, lessonId } = req.params;
  if (!isId(courseId) || !isId(lessonId)) return res.status(400).json({ error: "Invalid course or lesson id." });
  const course = await Course.findOne({ _id: courseId, published: true });
  if (!course) return res.status(404).json({ error: "Course not found." });
  const lesson = course.lessons.id(lessonId); if (!lesson) return res.status(404).json({ error: "Lesson not found." });
  if (!lesson.isFreePreview && !(await hasAccess(req.user, "course", course))) return res.status(403).json({ error: "Course access required." });
  const percent = Math.max(0, Math.min(100, Number(req.body.progressPercent) || 0));
  const position = Math.max(0, Math.min(86400, Number(req.body.lastPositionSeconds) || 0));
  const progress = await LessonProgress.findOneAndUpdate({ userId: req.user._id, courseId, lessonId }, { $set: { progressPercent: percent, lastPositionSeconds: position, completed: percent >= 95, completedAt: percent >= 95 ? new Date() : null } }, { upsert: true, new: true, runValidators: true });
  res.json({ progress });
}));
app.get("/api/progress/me", requireAuth, asyncRoute(async (req, res) => {
  const progress = await LessonProgress.find({ userId: req.user._id }).populate("courseId", "title").sort({ updatedAt: -1 }).limit(500);
  res.json({ progress });
}));
app.get("/api/tests", asyncRoute(async (req, res) => {
  const filter = { published: true }; if (req.query.exam) filter.exam = asText(req.query.exam, 100);
  if (req.query.category) filter.category = asText(req.query.category, 50);
  const tests = await Test.find(filter).select("-questions").sort({ createdAt: -1 }); res.json({ tests });
}));
app.get("/api/tests/:id", asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid test id." });
  const test = await Test.findOne({ _id: req.params.id, published: true }); if (!test) return res.status(404).json({ error: "Test not found." });
  const user = await optionalUser(req); if (!(await hasAccess(user, "test", test))) return res.status(403).json({ error: "Test access pending approval." });
  res.json({ test: safeTest(test) });
}));
app.post("/api/tests/:id/start", requireAuth, submitLimiter, asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid test id." });
  const test = await Test.findOne({ _id: req.params.id, published: true }); if (!test) return res.status(404).json({ error: "Test not found." });
  if (!(await hasAccess(req.user, "test", test))) return res.status(403).json({ error: "Test access pending approval." });
  const existing = await TestSession.findOne({ userId: req.user._id, testId: test._id, status: "active", expiresAt: { $gt: new Date() } });
  if (existing) return res.status(409).json({ error: "An attempt is already active.", sessionId: existing._id });
  const session = await TestSession.create({ userId: req.user._id, testId: test._id, expiresAt: new Date(Date.now() + (test.durationMinutes + 5) * 60 * 1000) });
  res.status(201).json({ sessionId: session._id, expiresAt: session.expiresAt, test: safeTest(test) });
}));
app.post("/api/tests/:id/submit", requireAuth, submitLimiter, asyncRoute(async (req, res) => {
  if (!isId(req.params.id) || !isId(req.body.sessionId)) return res.status(400).json({ error: "Invalid test or session id." });
  const test = await Test.findOne({ _id: req.params.id, published: true }); if (!test) return res.status(404).json({ error: "Test not found." });
  const session = await TestSession.findOne({ _id: req.body.sessionId, userId: req.user._id, testId: test._id, status: "active" });
  if (!session) return res.status(409).json({ error: "Test session is invalid or already submitted." });
  if (session.expiresAt <= new Date()) { session.status = "expired"; await session.save(); return res.status(409).json({ error: "Test time expired." }); }
  const submitted = Array.isArray(req.body.answers) ? req.body.answers : [];
  if (submitted.length > test.questions.length) return res.status(400).json({ error: "Invalid answer list." });
  const answerMap = new Map();
  for (const a of submitted) if (a && isId(a.questionId) && Number.isInteger(Number(a.selectedIndex))) answerMap.set(String(a.questionId), Number(a.selectedIndex));
  let correct = 0, wrong = 0, skipped = 0, score = 0, maxScore = 0;
  const sectionMap = new Map(); const review = [];
  for (const q of test.questions) {
    const marks = Number(q.marks ?? test.positiveMarks ?? 1); const negative = Number(q.negativeMarks ?? test.negativeMarks ?? 0); maxScore += marks;
    const selected = answerMap.has(String(q._id)) ? answerMap.get(String(q._id)) : -1;
    const valid = selected >= 0 && selected < q.options.length;
    const isCorrect = valid && selected === q.answerIndex;
    if (!valid) skipped++; else if (isCorrect) { correct++; score += marks; } else { wrong++; score -= negative; }
    const section = q.section || "General"; const stats = sectionMap.get(section) || { section, total: 0, correct: 0, wrong: 0, skipped: 0, score: 0 };
    stats.total++; if (!valid) stats.skipped++; else if (isCorrect) { stats.correct++; stats.score += marks; } else { stats.wrong++; stats.score -= negative; }
    sectionMap.set(section, stats);
    review.push({ questionId: q._id, selectedIndex: valid ? selected : -1, correctIndex: q.answerIndex, isCorrect, marksAwarded: !valid ? 0 : isCorrect ? marks : -negative, explanation: q.explanation || "" });
  }
  score = Math.round(score * 100) / 100; maxScore = Math.round(maxScore * 100) / 100;
  const attempted = correct + wrong; const accuracy = attempted ? Math.round(correct / attempted * 10000) / 100 : 0;
  const timeSpent = Math.max(0, Math.min(86400, Math.floor((Date.now() - session.startedAt.getTime()) / 1000)));
  const attempt = await Attempt.create({ userId: req.user._id, testId: test._id, exam: test.exam, score, maxScore, attempted, correct, wrong, skipped, accuracy, timeSpent, answers: review.map(({ questionId, selectedIndex }) => ({ questionId, selectedIndex })), sectionStats: [...sectionMap.values()] });
  session.status = "submitted"; session.submittedAt = new Date(); await session.save();
  res.status(201).json({ result: { score, maxScore, attempted, correct, wrong, skipped, accuracy, timeSpent, review, sectionStats: [...sectionMap.values()] }, attemptId: attempt._id });
}));
app.get("/api/attempts/me", requireAuth, asyncRoute(async (req, res) => {
  const attempts = await Attempt.find({ userId: req.user._id }).populate("testId", "title exam").sort({ submittedAt: -1 }).limit(100);
  res.json({ attempts });
}));
app.get("/api/attempts/:id", requireAuth, asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid attempt id." });
  const attempt = await Attempt.findOne({ _id: req.params.id, userId: req.user._id }).populate("testId", "title exam");
  if (!attempt && !isAdmin(req.user)) return res.status(404).json({ error: "Attempt not found." });
  const result = attempt || await Attempt.findById(req.params.id).populate("testId", "title exam");
  if (!result) return res.status(404).json({ error: "Attempt not found." });
  res.json({ attempt: result });
}));

/* ========================= PURCHASE REQUESTS / ACCESS ========================= */
app.post("/api/purchase-requests", requireAuth, asyncRoute(async (req, res) => {
  const { resourceType, resourceId } = req.body || {};
  if (!["course", "test", "batch"].includes(resourceType) || !isId(resourceId)) return res.status(400).json({ error: "Invalid purchase request." });
  const Model = resourceType === "course" ? Course : resourceType === "test" ? Test : Batch;
  const resource = await Model.findOne({ _id: resourceId, published: true });
  if (!resource) return res.status(404).json({ error: "Item not found." });
  if (Number(resource.price || 0) <= 0) return res.status(400).json({ error: "This item is free." });
  if (await hasAccess(req.user, resourceType, resource)) return res.status(409).json({ error: "You already have access." });
  const pending = await PurchaseRequest.findOne({ userId: req.user._id, resourceType, resourceId, status: "pending" });
  if (pending) return res.status(409).json({ error: "A request is already pending." });
  const request = await PurchaseRequest.create({ userId: req.user._id, resourceType, resourceId, amount: resource.price, paymentReference: asText(req.body.paymentReference, 120), note: asText(req.body.note, 1000) });
  res.status(201).json({ request });
}));
app.get("/api/purchase-requests/me", requireAuth, asyncRoute(async (req, res) => {
  const requests = await PurchaseRequest.find({ userId: req.user._id }).sort({ createdAt: -1 }).limit(100);
  res.json({ requests });
}));
app.get("/api/access/me", requireAuth, asyncRoute(async (req, res) => {
  const grants = await AccessGrant.find({ userId: req.user._id, status: "approved", $or: [{ expiresAt: null }, { expiresAt: { $gt: new Date() } }] }).sort({ createdAt: -1 });
  res.json({ grants });
}));

/* ========================= NOTIFICATIONS ========================= */
app.get("/api/notifications", requireAuth, asyncRoute(async (req, res) => {
  const items = await Notification.find({ published: true, targetRole: { $in: ["all", req.user.role] } }).sort({ createdAt: -1 }).limit(100).lean();
  const reads = await NotificationRead.find({ userId: req.user._id, notificationId: { $in: items.map(x => x._id) } }).select("notificationId").lean();
  const readIds = new Set(reads.map(x => String(x.notificationId)));
  res.json({ notifications: items.map(x => ({ ...x, read: readIds.has(String(x._id)) })) });
}));
app.post("/api/notifications/:id/read", requireAuth, asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid notification id." });
  const item = await Notification.findOne({ _id: req.params.id, published: true });
  if (!item) return res.status(404).json({ error: "Notification not found." });
  await NotificationRead.findOneAndUpdate({ notificationId: item._id, userId: req.user._id }, { $setOnInsert: { readAt: new Date() } }, { upsert: true, new: true });
  res.json({ success: true });
}));

/* ========================= CHAT / DOUBTS / VIDEO COMMENTS ========================= */
app.get("/api/chat/messages", requireAuth, asyncRoute(async (req, res) => {
  const messages = await ChatMessage.find({ userId: req.user._id }).sort({ createdAt: 1 }).limit(300);
  res.json({ messages });
}));
app.post("/api/chat/messages", requireAuth, commentLimiter, asyncRoute(async (req, res) => {
  const message = asText(req.body.message, 2000);
  if (!message) return res.status(400).json({ error: "Message cannot be empty." });
  const item = await ChatMessage.create({ userId: req.user._id, message, senderRole: req.user.role });
  res.status(201).json({ message: item });
}));
app.post("/api/doubts", requireAuth, commentLimiter, asyncRoute(async (req, res) => {
  const message = asText(req.body.message, 2000);
  if (!message) return res.status(400).json({ error: "Write your doubt first." });
  const doubt = await Doubt.create({ userId: req.user._id, courseId: isId(req.body.courseId) ? req.body.courseId : undefined, lessonId: isId(req.body.lessonId) ? req.body.lessonId : undefined, message });
  res.status(201).json({ doubt });
}));
app.get("/api/doubts/me", requireAuth, asyncRoute(async (req, res) => {
  const doubts = await Doubt.find({ userId: req.user._id }).sort({ createdAt: -1 }).limit(100);
  res.json({ doubts });
}));
app.post("/api/courses/:courseId/lessons/:lessonId/comments", requireAuth, commentLimiter, asyncRoute(async (req, res) => {
  const { courseId, lessonId } = req.params;
  if (!isId(courseId) || !isId(lessonId)) return res.status(400).json({ error: "Invalid course or lesson id." });
  const course = await Course.findOne({ _id: courseId, published: true });
  if (!course || !course.lessons.id(lessonId)) return res.status(404).json({ error: "Lesson not found." });
  const lesson = course.lessons.id(lessonId);
  if (!lesson.isFreePreview && !(await hasAccess(req.user, "course", course))) return res.status(403).json({ error: "Course access required." });
  const message = asText(req.body.message, 1000);
  if (!message) return res.status(400).json({ error: "Comment cannot be empty." });
  const comment = await VideoComment.create({ courseId, lessonId, userId: req.user._id, message });
  res.status(201).json({ comment });
}));
app.get("/api/courses/:courseId/lessons/:lessonId/comments", asyncRoute(async (req, res) => {
  const { courseId, lessonId } = req.params;
  if (!isId(courseId) || !isId(lessonId)) return res.status(400).json({ error: "Invalid course or lesson id." });
  const comments = await VideoComment.find({ courseId, lessonId }).populate("userId", "name profilePhoto").sort({ createdAt: -1 }).limit(100);
  res.json({ comments });
}));

/* ========================= STUDY MATERIAL / DAILY QUIZ ========================= */
app.get("/api/study-materials", asyncRoute(async (req, res) => {
  const filter = { published: true };
  if (req.query.exam) filter.exam = asText(req.query.exam, 100);
  if (req.query.subject) filter.subject = asText(req.query.subject, 100);
  const materials = await StudyMaterial.find(filter).select("-pdfUrl").sort({ createdAt: -1 });
  res.json({ materials });
}));
app.get("/api/study-materials/:id/access", requireAuth, asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid material id." });
  const material = await StudyMaterial.findOne({ _id: req.params.id, published: true });
  if (!material) return res.status(404).json({ error: "Material not found." });
  if (Number(material.price || 0) > 0) {
    const grant = await AccessGrant.findOne({ userId: req.user._id, resourceType: "course", resourceId: material._id, status: "approved" });
    if (!grant && !isAdmin(req.user)) return res.status(403).json({ error: "Material access pending approval." });
  }
  res.json({ material: { _id: material._id, title: material.title, pdfUrl: material.pdfUrl } });
}));
app.get("/api/daily-quizzes", asyncRoute(async (req, res) => {
  const quizzes = await DailyQuiz.find({ published: true }).select("-questions.answerIndex").sort({ date: -1 }).limit(30);
  res.json({ quizzes });
}));
app.get("/api/daily-quizzes/:id", asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid quiz id." });
  const quiz = await DailyQuiz.findOne({ _id: req.params.id, published: true });
  if (!quiz) return res.status(404).json({ error: "Quiz not found." });
  res.json({ quiz: { ...quiz.toObject(), questions: quiz.questions.map(publicQuestion) } });
}));

/* ========================= ADMIN DASHBOARD ========================= */
app.get("/api/admin/dashboard", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  const [students, courses, tests, batches, pendingRequests, attempts, doubts] = await Promise.all([
    User.countDocuments({ role: "student" }), Course.countDocuments(), Test.countDocuments(), Batch.countDocuments(),
    PurchaseRequest.countDocuments({ status: "pending" }), Attempt.countDocuments(), Doubt.countDocuments({ status: "open" })
  ]);
  res.json({ stats: { students, courses, tests, batches, pendingRequests, attempts, openDoubts: doubts } });
}));
app.get("/api/admin/students", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  const q = asText(req.query.search, 100);
  const filter = { role: "student" };
  if (q) filter.$or = [{ name: new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i") }, { email: new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i") }, { mobile: q }];
  const students = await User.find(filter).sort({ createdAt: -1 }).select("-passwordHash").limit(200);
  res.json({ students });
}));
app.patch("/api/admin/students/:id/status", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid student id." });
  if (!["active", "blocked"].includes(req.body.status)) return res.status(400).json({ error: "Invalid status." });
  const student = await User.findOneAndUpdate({ _id: req.params.id, role: "student" }, { status: req.body.status }, { new: true }).select("-passwordHash");
  if (!student) return res.status(404).json({ error: "Student not found." });
  res.json({ student });
}));

/* ========================= ADMIN COURSE / TEST / BATCH MANAGEMENT ========================= */
app.get("/api/admin/courses", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  const courses = await Course.find().sort({ createdAt: -1 }).limit(300);
  res.json({ courses });
}));
app.post("/api/admin/courses", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  const b = req.body || {};
  const course = await Course.create({
    title: asText(b.title, 180), exam: asText(b.exam || "General", 100),
    description: asText(b.description, 5000), thumbnail: asText(b.thumbnail, 1000),
    price: Math.max(0, Number(b.price) || 0), accessDays: Math.max(0, Number(b.accessDays) || 0),
    published: Boolean(b.published),
    lessons: Array.isArray(b.lessons) ? b.lessons.slice(0, 300).map(l => ({
      title: asText(l.title, 180), description: asText(l.description, 2000),
      videoUrl: asText(l.videoUrl, 2000), pdfUrl: asText(l.pdfUrl, 2000),
      durationMinutes: Math.max(0, Number(l.durationMinutes) || 0),
      isFreePreview: Boolean(l.isFreePreview), order: Number(l.order) || 0
    })) : []
  });
  res.status(201).json({ course });
}));
app.patch("/api/admin/courses/:id", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid course id." });
  const b = req.body || {}; const update = {};
  for (const key of ["title", "exam", "description", "thumbnail", "published", "price", "accessDays", "lessons"]) if (b[key] !== undefined) update[key] = b[key];
  const course = await Course.findByIdAndUpdate(req.params.id, update, { new: true, runValidators: true });
  if (!course) return res.status(404).json({ error: "Course not found." });
  res.json({ course });
}));
app.delete("/api/admin/courses/:id", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid course id." });
  const course = await Course.findByIdAndDelete(req.params.id);
  if (!course) return res.status(404).json({ error: "Course not found." });
  res.json({ success: true });
}));
app.get("/api/admin/tests", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  const tests = await Test.find().sort({ createdAt: -1 }).limit(300);
  res.json({ tests });
}));
app.post("/api/admin/tests", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  const b = req.body || {};
  const test = await Test.create({
    title: asText(b.title, 180), exam: asText(b.exam || "General", 100),
    description: asText(b.description, 5000), category: asText(b.category || "mock", 50),
    durationMinutes: Math.max(1, Number(b.durationMinutes) || 60),
    totalMarks: Math.max(0, Number(b.totalMarks) || 0),
    price: Math.max(0, Number(b.price) || 0), accessDays: Math.max(0, Number(b.accessDays) || 0),
    positiveMarks: Math.max(0, Number(b.positiveMarks ?? 1)),
    negativeMarks: Math.max(0, Number(b.negativeMarks) || 0),
    published: Boolean(b.published),
    questions: Array.isArray(b.questions) ? b.questions.slice(0, 500).map(q => ({
      section: asText(q.section || "General", 100), text: q.text,
      options: Array.isArray(q.options) ? q.options.slice(0, 10) : [],
      answerIndex: Number(q.answerIndex), explanation: q.explanation || "",
      marks: Math.max(0, Number(q.marks ?? b.positiveMarks ?? 1)),
      negativeMarks: Math.max(0, Number(q.negativeMarks ?? b.negativeMarks ?? 0)),
      imageUrl: asText(q.imageUrl, 1000), difficulty: asText(q.difficulty || "medium", 30), source: asText(q.source, 100)
    })) : []
  });
  res.status(201).json({ test });
}));
app.patch("/api/admin/tests/:id", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid test id." });
  const b = req.body || {}; const update = {};
  for (const key of ["title", "exam", "description", "category", "durationMinutes", "totalMarks", "price", "accessDays", "positiveMarks", "negativeMarks", "published", "questions"]) if (b[key] !== undefined) update[key] = b[key];
  const test = await Test.findByIdAndUpdate(req.params.id, update, { new: true, runValidators: true });
  if (!test) return res.status(404).json({ error: "Test not found." });
  res.json({ test });
}));
app.delete("/api/admin/tests/:id", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid test id." });
  const test = await Test.findByIdAndDelete(req.params.id);
  if (!test) return res.status(404).json({ error: "Test not found." });
  res.json({ success: true });
}));
app.get("/api/admin/batches", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  const batches = await Batch.find().sort({ createdAt: -1 }).limit(300);
  res.json({ batches });
}));
app.post("/api/admin/batches", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  const b = req.body || {};
  const batch = await Batch.create({
    title: asText(b.title, 180), exam: asText(b.exam || "General", 100),
    description: asText(b.description, 3000), thumbnail: asText(b.thumbnail, 1000),
    price: Math.max(0, Number(b.price) || 0), accessDays: Math.max(0, Number(b.accessDays) || 0),
    courseIds: Array.isArray(b.courseIds) ? b.courseIds.filter(isId) : [],
    published: Boolean(b.published), startDate: b.startDate || null, endDate: b.endDate || null
  });
  res.status(201).json({ batch });
}));
app.patch("/api/admin/batches/:id", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid batch id." });
  const b = req.body || {}; const update = {};
  for (const key of ["title", "exam", "description", "thumbnail", "price", "accessDays", "courseIds", "published", "startDate", "endDate"]) if (b[key] !== undefined) update[key] = b[key];
  const batch = await Batch.findByIdAndUpdate(req.params.id, update, { new: true, runValidators: true });
  if (!batch) return res.status(404).json({ error: "Batch not found." });
  res.json({ batch });
}));
app.delete("/api/admin/batches/:id", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid batch id." });
  const batch = await Batch.findByIdAndDelete(req.params.id);
  if (!batch) return res.status(404).json({ error: "Batch not found." });
  res.json({ success: true });
}));
