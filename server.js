const express = require('express');
const app = express();
const cors = require("cors");
const dotenv = require("dotenv");
dotenv.config();

const passport = require("passport");
const passportJWT = require("passport-jwt");
const jwt = require("jsonwebtoken");
const userService = require("./user-service.js");

const HTTP_PORT = process.env.PORT || 8080;

const JWTStrategy = passportJWT.Strategy;

if (!process.env.JWT_SECRET) {
  console.error("JWT_SECRET is not set. Sign-in will not work until it is added to the environment.");
}
if (!process.env.MONGO_URL) {
  console.error("MONGO_URL is not set. Sign-in will not work until it is added to the environment.");
}

passport.use(
  new JWTStrategy(
    {
      jwtFromRequest: (req) => {
        const authHeader = req.headers.authorization;
        if (authHeader && authHeader.startsWith("JWT ")) {
          return authHeader.split(" ")[1];
        }
        return null;
      },
      // Fallback keeps passport from throwing at startup when the env var is missing;
      // tokens signed with the real secret will simply not verify.
      secretOrKey: process.env.JWT_SECRET || "missing-jwt-secret"
    },
    async (jwt_payload, done) => {
      try {
        const user = await userService.getUserById(jwt_payload._id);
        return done(null, user || false);
      } catch (err) {
        // Unknown or deleted user: treat as unauthorized (401), not a server error
        return done(null, false);
      }
    }
  )
);

app.use(express.json());
app.use(cors());
app.use(passport.initialize());

// Health check that does not need the database
app.get("/", (req, res) => {
  res.json({ message: "API is running" });
});

// Make sure the database is connected before any /api route runs.
// On Vercel each function instance starts cold, so we connect lazily and reuse the connection.
app.use("/api", async (req, res, next) => {
  try {
    await userService.connect();
    next();
  } catch (err) {
    console.error("Database connection failed:", err && err.message ? err.message : err);
    res.status(503).json({
      message: "The sign-in service can't reach its database right now. Please try again shortly."
    });
  }
});

// ------------------- ROUTES -------------------

app.post("/api/user/register", (req, res) => {
  userService.registerUser(req.body)
    .then((msg) => res.json({ message: msg }))
    .catch((msg) => res.status(422).json({ message: msg }));
});

app.post("/api/user/login", async (req, res) => {
  if (!process.env.JWT_SECRET) {
    return res.status(500).json({ message: "Sign-in is not configured on the server (JWT_SECRET missing)." });
  }
  try {
    const user = await userService.checkUser(req.body);
    const payload = {
      _id: user._id,
      userName: user.userName
    };

    const token = jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '1h' }); // Token expires in 1 hour

    res.json({ message: "Login successful", token });
  } catch (msg) {
    res.status(422).json({ message: msg });
  }
});

app.get("/api/user/favourites", passport.authenticate('jwt', { session: false }), (req, res) => {
  userService.getFavourites(req.user._id)
    .then(data => res.json(data))
    .catch(msg => res.status(422).json({ error: msg }));
});

app.put("/api/user/favourites/:id", passport.authenticate('jwt', { session: false }), (req, res) => {
  userService.addFavourite(req.user._id, req.params.id)
    .then(data => res.json(data))
    .catch(msg => res.status(422).json({ error: msg }));
});

app.delete("/api/user/favourites/:id", passport.authenticate('jwt', { session: false }), (req, res) => {
  userService.removeFavourite(req.user._id, req.params.id)
    .then(data => res.json(data))
    .catch(msg => res.status(422).json({ error: msg }));
});

app.get("/api/user/history", passport.authenticate('jwt', { session: false }), (req, res) => {
  userService.getHistory(req.user._id)
    .then(data => res.json(data))
    .catch(msg => res.status(422).json({ error: msg }));
});

app.put("/api/user/history/:id", passport.authenticate('jwt', { session: false }), (req, res) => {
  userService.addHistory(req.user._id, req.params.id)
    .then(data => res.json(data))
    .catch(msg => res.status(422).json({ error: msg }));
});

app.delete("/api/user/history/:id", passport.authenticate('jwt', { session: false }), (req, res) => {
  userService.removeHistory(req.user._id, req.params.id)
    .then(data => res.json(data))
    .catch(msg => res.status(422).json({ error: msg }));
});

// ------------------- SERVER -------------------

// Running locally (`npm start`): listen on a port.
// On Vercel the exported app is used as the request handler instead.
if (require.main === module) {
  app.listen(HTTP_PORT, () => {
    console.log("API listening on: " + HTTP_PORT);
  });
}

module.exports = app;
