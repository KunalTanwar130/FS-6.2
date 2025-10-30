const express = require("express");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const bodyParser = require("body-parser");
const users = require("./users");

const app = express();
app.use(bodyParser.json());

const SECRET_KEY = "mybanksecret"; // JWT secret key

// 🧱 REGISTER endpoint
app.post("/register", async (req, res) => {
  const { username, password } = req.body;

  const existingUser = users.find(u => u.username === username);
  if (existingUser) {
    return res.status(400).json({ message: "User already exists" });
  }

  const hashedPassword = await bcrypt.hash(password, 10);
  users.push({ username, password: hashedPassword });
  res.status(201).json({ message: "User registered successfully" });
});

// 🔑 LOGIN endpoint
app.post("/login", async (req, res) => {
  const { username, password } = req.body;

  const user = users.find(u => u.username === username);
  if (!user) return res.status(404).json({ message: "User not found" });

  const validPassword = await bcrypt.compare(password, user.password);
  if (!validPassword) return res.status(401).json({ message: "Invalid password" });

  const token = jwt.sign({ username }, SECRET_KEY, { expiresIn: "1h" });
  res.status(200).json({ message: "Login successful", token });
});

// 🛡️ Middleware to verify token
function authenticateToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) return res.status(401).json({ message: "Token missing" });

  jwt.verify(token, SECRET_KEY, (err, user) => {
    if (err) return res.status(403).json({ message: "Invalid or expired token" });
    req.user = user;
    next();
  });
}

// 💰 PROTECTED route (e.g., check balance)
app.get("/balance", authenticateToken, (req, res) => {
  res.json({
    message: `Hello ${req.user.username}, your account balance is ₹50,000.`,
  });
});

// 💸 PROTECTED route (fund transfer)
app.post("/transfer", authenticateToken, (req, res) => {
  const { toAccount, amount } = req.body;
  res.json({
    message: `₹${amount} transferred successfully to account ${toAccount}`,
    user: req.user.username,
  });
});

// 🚀 Start server
app.listen(3000, () => {
  console.log("✅ Secure Banking API running on http://localhost:3000");
});
