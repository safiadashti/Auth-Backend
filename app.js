import express from "express";
import cors from "cors";
import authRoutes from "./routes/authRoutes.js";
import { connectDB } from "./config/db.js";

const app = express();

const allowedOrigins = (process.env.CLIENT_URL || "http://localhost:5173")
  .split(",").map((origin) => origin.trim());

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin) || origin.startsWith("http://localhost:")) {
      return callback(null, true);
    }
    return callback(new Error("Origin is not allowed by CORS"));
  }
}));
app.use(express.json({ limit: "10kb" }));

// Connect before handling API requests. Mongoose reuses the connection in warm functions.
app.use(async (req, res, next) => {
  try { await connectDB(); next(); }
  catch (error) { console.error("Database connection error:", error.message); res.status(503).json({ message: "Database unavailable. Check server configuration." }); }
});

app.get("/api/health", (_req, res) => res.json({ status: "ok", message: "MERN Auth API is running" }));
app.use("/api/auth", authRoutes);

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ message: "Unexpected server error." });
});

export default app;
