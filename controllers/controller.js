import User from "../models/userModel.js";
import bcrypt from "bcrypt";
import { transporter } from "../config/nodemailerConfig.js";
import dotenv from "dotenv";
dotenv.config();

export class UserGetController {
    getSignUpPage = (req, res) => res.render("signup", { message: "" });

    getSignInPage = (req, res) => res.render("signin", { message: "" });

    homePage = (req, res) => {
        const isLocalSession = !!(req.session && req.session.userEmail);
        const isGoogleAuthed =
            typeof req.isAuthenticated === "function" && req.isAuthenticated();
        if (!isLocalSession && !isGoogleAuthed) {
            return res
                .status(401)
                .render("signin", { message: "Please sign in to view the homepage" });
        }
        return res.render("homepage");
    };

    getForgotPassword = (req, res) =>
        res.render("forgot-password", { message: "" });

    getChangePassword = (req, res) => {
        const isLocalSession = !!(req.session && req.session.userEmail);
        const isGoogleAuthed =
            typeof req.isAuthenticated === "function" && req.isAuthenticated();
        if (!isLocalSession && !isGoogleAuthed) {
            return res
                .status(401)
                .render("signin", { message: "Please sign in to change the password" });
        }
        return res.render("change-password", { message: "" });
    };

    // ✅ Sign out an toàn
    logoutUser = (req, res) => {
        if (!req.session) {
            res.clearCookie("connect.sid");
            return res.render("signin", { message: "You have been logged out" });
        }

        req.session.destroy(() => {
            res.clearCookie("connect.sid");
            req.user = null;
            return res.render("signin", { message: "You have been logged out" });
        });
    };

}

export class UserPostController {
    createUser = async(req, res) => {
        try {
            const { username, email, password, cpassword } = req.body;
            if (!username || !email || !password || !cpassword) {
                return res.status(400).render("signup", { message: "Missing fields" });
            }
            if (password !== cpassword) {
                return res
                    .status(400)
                    .render("signup", { message: "Passwords don't match" });
            }

            const existingUser = await User.findOne({ email });
            if (existingUser) {
                return res
                    .status(400)
                    .render("signup", { message: "User already exists" });
            }

            const hashedPassword = await bcrypt.hash(password, 10);
            const newUser = new User({ username, email, password: hashedPassword });
            await newUser.save();
            return res
                .status(201)
                .render("signin", { message: "User created successfully" });
        } catch (error) {
            console.error(error);
            return res.status(500).render("signup", { message: "Server error" });
        }
    };

    signInUser = async(req, res) => {
        try {
            const { email, password } = req.body;
            const recaptcha = req.body["g-recaptcha-response"];
            if (!recaptcha) {
                return res
                    .status(400)
                    .render("signin", { message: "Please select captcha" });
            }

            const user = await User.findOne({ email });
            if (!user) {
                return res.status(404).render("signin", { message: "User doesn't exist" });
            }

            const ok = await bcrypt.compare(password, user.password);
            if (!ok) {
                return res
                    .status(400)
                    .render("signin", { message: "Invalid credentials" });
            }

            req.session.userEmail = email;
            return res.redirect("/user/homepage");
        } catch (error) {
            console.error(error);
            return res.status(500).render("signin", { message: "Server error" });
        }
    };

    forgotPassword = async(req, res) => {
        try {
            const { email } = req.body;
            const user = await User.findOne({ email });
            if (!user) {
                return res
                    .status(404)
                    .render("forgot-password", { message: "User doesn't exist" });
            }

            const newPasswordPlain = Math.random().toString(36).slice(-8);
            const newPasswordHashed = await bcrypt.hash(newPasswordPlain, 10);

            try {
                await transporter.sendMail({
                    from: process.env.EMAIL,
                    to: email,
                    subject: "Password Reset",
                    text: `Your new password is: ${newPasswordPlain}`,
                });
            } catch (mailErr) {
                console.error(mailErr);
                return res
                    .status(400)
                    .render("forgot-password", { message: "Email not valid or mail error" });
            }

            user.password = newPasswordHashed;
            await user.save();
            return res
                .status(200)
                .render("signin", { message: "New password has been sent to your email" });
        } catch (error) {
            console.error(error);
            return res
                .status(500)
                .render("forgot-password", { message: "Server error" });
        }
    };

    changePassword = async(req, res) => {
        try {
            const { oldPassword, newPassword } = req.body;
            const email =
                (req.session && req.session.userEmail) ||
                (req.user && req.user._json && req.user._json.email);

            if (!email) {
                return res
                    .status(401)
                    .render("signin", { message: "Please sign in to change the password" });
            }

            const user = await User.findOne({ email });
            if (!user) {
                return res
                    .status(404)
                    .render("change-password", { message: "User doesn't exist" });
            }

            const ok = await bcrypt.compare(oldPassword, user.password);
            if (!ok) {
                return res
                    .status(400)
                    .render("change-password", { message: "Invalid credentials" });
            }

            const hashed = await bcrypt.hash(newPassword, 10);
            user.password = hashed;
            await user.save();
            return res
                .status(200)
                .render("signin", { message: "Password changed successfully" });
        } catch (error) {
            console.error(error);
            return res
                .status(500)
                .render("change-password", { message: "Server error" });
        }
    };
}