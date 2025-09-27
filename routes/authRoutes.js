import express from "express";
import passport from "passport";

const authRouter = express.Router();

authRouter.get(
    "/google",
    passport.authenticate("google", { scope: ["email", "profile"] })
);

authRouter.get(
    "/google/callback",
    passport.authenticate("google", { failureRedirect: "/user/signin" }),
    (req, res) => {
        let email = "";
        if (req.user && req.user._json && req.user._json.email) {
            email = req.user._json.email;
        }
        if (email && req.session) req.session.userEmail = email;
        res.redirect("/user/homepage");
    }
);

export default authRouter;