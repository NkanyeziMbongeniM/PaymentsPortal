const express = require("express");
const cors = require("cors");
const bodyParser = require("body-parser");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();

app.use(cors());
app.use(bodyParser.json());

// Security headers
app.use(helmet());

// Rate limit to reduce brute force and DDoS attempts
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: "Too many requests. Please try again later."
});

app.use(limiter);

// Temporary database
let users = [];
let payments = [];

// TEST ROUTE
app.get("/", (req, res) => {
  res.send("Backend working");
});

// REGISTER
app.post("/api/register", async (req, res) => {
  const { name, idNumber, accountNumber, password } = req.body;

  const nameRegex = /^[A-Za-z\s]{2,50}$/;
  const idRegex = /^[0-9]{13}$/;
  const accountRegex = /^[0-9]{8,12}$/;
  const passwordRegex = /^(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9])(?=.*[@#$%^&+=!]).{8,}$/;

  if (!nameRegex.test(name)) {
    return res.json({ message: "Invalid name" });
  }

  if (!idRegex.test(idNumber)) {
    return res.json({ message: "Invalid ID number" });
  }

  if (!accountRegex.test(accountNumber)) {
    return res.json({ message: "Invalid account number" });
  }

  if (!passwordRegex.test(password)) {
    return res.json({ message: "Weak password" });
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  users.push({
    name,
    idNumber,
    accountNumber,
    password: hashedPassword
  });

  res.json({ message: "User registered successfully" });
});

// LOGIN
app.post("/api/login", async (req, res) => {
  const { accountNumber, password } = req.body;

  const user = users.find(u => u.accountNumber === accountNumber);

  if (!user) {
    return res.json({ message: "User not found" });
  }

  const isMatch = await bcrypt.compare(password, user.password);

  if (!isMatch) {
    return res.json({ message: "Invalid password" });
  }

  const token = jwt.sign(
    { accountNumber: user.accountNumber },
    "secretkey",
    { expiresIn: "1h" }
  );

  res.json({
    message: "Login successful",
    token: token
  });
});

// VERIFY TOKEN
const verifyToken = (req, res, next) => {
  const token = req.headers["authorization"];

  if (!token) {
    return res.json({ message: "Access denied" });
  }

  try {
    const verified = jwt.verify(token, "secretkey");
    req.user = verified;
    next();
  } catch (err) {
    res.json({ message: "Invalid token" });
  }
};

// PAYMENT ROUTE
app.post("/api/payment", verifyToken, (req, res) => {
  const { amount, currency, provider, beneficiaryAccount, swiftCode } = req.body;

  const amountRegex = /^[0-9]+(\.[0-9]{1,2})?$/;
  const currencyRegex = /^[A-Z]{3}$/;
  const accountRegex = /^[0-9]{8,12}$/;
  const swiftRegex = /^[A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?$/;

  if (!amountRegex.test(amount)) {
    return res.json({ message: "Invalid amount" });
  }

  if (!currencyRegex.test(currency)) {
    return res.json({ message: "Invalid currency" });
  }

  if (!accountRegex.test(beneficiaryAccount)) {
    return res.json({ message: "Invalid beneficiary account" });
  }

  if (!swiftRegex.test(swiftCode)) {
    return res.json({ message: "Invalid SWIFT code" });
  }

  const payment = {
    id: payments.length + 1,
    amount,
    currency,
    provider,
    beneficiaryAccount,
    swiftCode,
    status: "Pending Verification"
  };

  payments.push(payment);

  res.json({ message: "Payment submitted for verification" });
});

// VIEW PAYMENTS
app.get("/api/payments", verifyToken, (req, res) => {
  res.json(payments);
});

// VERIFY PAYMENT
app.put("/api/payments/:id/verify", verifyToken, (req, res) => {
  const payment = payments.find(p => p.id == req.params.id);

  if (!payment) {
    return res.json({ message: "Payment not found" });
  }

  if (payment.status !== "Pending Verification") {
    return res.json({ message: "Already processed" });
  }

  payment.status = "Verified";

  res.json({ message: "Payment verified" });
});

// SUBMIT TO SWIFT
app.post("/api/payments/:id/submit-swift", verifyToken, (req, res) => {
  const payment = payments.find(p => p.id == req.params.id);

  if (!payment) {
    return res.json({ message: "Payment not found" });
  }

  if (payment.status !== "Verified") {
    return res.json({ message: "Verify first" });
  }

  payment.status = "Submitted to SWIFT";

  res.json({ message: "Submitted to SWIFT" });
});

// RUN SERVER
app.listen(5000, () => {
  console.log("Server running on http://localhost:5000");
});