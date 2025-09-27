import express from "express";
import ejsLayouts from "express-ejs-layouts";
import path from "path";
import { fileURLToPath } from "url";
import dotenv from "dotenv";
import session from "express-session";
import passport from "passport";
import { Strategy as GoogleStrategy } from "passport-google-oauth20";

import { connectUsingMongoose } from "./config/mongodb.js";
import router from "./routes/routes.js";
import authrouter from "./routes/authRoutes.js";

dotenv.config();

const __filename = fileURLToPath(
    import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 3000;

app.set("trust proxy", 1);

app.use(
    session({
        name: "connect.sid",
        secret: process.env.SESSION_SECRET || "SecretKey",
        resave: false,
        saveUninitialized: true,
        cookie: {
            httpOnly: true,
            secure: false,
            sameSite: "lax",
            maxAge: 1 * 60 * 1000, // 1 minute
        },
    })
);

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(passport.initialize());
app.use(passport.session());

// Google OAuth
if (
    process.env.CLIENT_ID &&
    process.env.CLIENT_SECRET &&
    process.env.GOOGLE_CALLBACK_URL
) {
    passport.use(
        new GoogleStrategy({
                clientID: process.env.CLIENT_ID,
                clientSecret: process.env.CLIENT_SECRET,
                callbackURL: process.env.GOOGLE_CALLBACK_URL,
            },
            (accessToken, refreshToken, profile, done) => done(null, profile)
        )
    );
}

passport.serializeUser((user, done) => done(null, user));
passport.deserializeUser((obj, done) => done(null, obj));

app.set("view engine", "ejs");
app.use(ejsLayouts);
app.set("views", path.join(__dirname, "views"));

app.use((req, res, next) => {
    res.locals.RECAPTCHA_SITE_KEY = process.env.RECAPTCHA_SITE_KEY || "";
    next();
});

app.use(express.static(path.join(__dirname, "public")));

connectUsingMongoose();

app.get("/", (req, res) => {
    res.send("Go to /user/signin for the login page.");
});

app.use("/user", router);
app.use("/auth", authrouter);

app.use((err, req, res, next) => {
    console.error("[ERROR]", err);
    res.status(500).send("Internal Server Error");
});

app.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
});