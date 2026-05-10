require("dotenv").config();

const express = require("express");
const cors = require("cors");
const nodemailer = require("nodemailer");
const admin = require("firebase-admin");

const app = express();

app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 10000;

// Firebase Admin
let serviceAccount;

if (process.env.FIREBASE_SERVICE_ACCOUNT_BASE64) {
  serviceAccount = JSON.parse(
    Buffer.from(process.env.FIREBASE_SERVICE_ACCOUNT_BASE64, "base64").toString("utf8")
  );
} else {
  serviceAccount = {
    projectId: process.env.FIREBASE_PROJECT_ID,
    clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
    privateKey: process.env.FIREBASE_PRIVATE_KEY?.replace(/\\n/g, "\n"),
  };
}

if (!admin.apps.length) {
  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount),
  });
}

const db = admin.firestore();

// Email Sender
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST || "smtp.gmail.com",
  port: Number(process.env.SMTP_PORT || 465),
  secure: String(process.env.SMTP_SECURE || "true") === "true",
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

function makeCode() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

function normalizeEmail(email) {
  return String(email || "").trim().toLowerCase();
}

async function saveAndSendCode(email, purpose) {
  const code = makeCode();
  const expiresAt = Date.now() + 10 * 60 * 1000;

  const codeId = `${email}_${purpose}`;

  await db.collection("emailCodes").doc(codeId).set({
    email,
    purpose,
    code,
    expiresAt,
    used: false,
    createdAt: admin.firestore.FieldValue.serverTimestamp(),
  });

  await transporter.sendMail({
    from: `"Murshid" <${process.env.SMTP_USER}>`,
    to: email,
    subject: "Murshid Verification Code",
    text: `Your Murshid verification code is: ${code}`,
    html: `
      <div style="font-family: Arial; padding: 20px;">
        <h2>Murshid Verification Code</h2>
        <p>Your verification code is:</p>
        <h1 style="letter-spacing: 4px;">${code}</h1>
        <p>This code expires in 10 minutes.</p>
      </div>
    `,
  });

  return code;
}

async function getUserDoc(uid) {
  const snap = await db.collection("users").doc(uid).get();
  return snap.exists ? snap.data() : null;
}

app.get("/", (req, res) => {
  res.json({
    message: "Murshid server is running.",
  });
});

// Sign Up
app.post("/auth/signup", async (req, res) => {
  try {
    const { firstName, lastName, email, password } = req.body;

    const cleanEmail = normalizeEmail(email);

    if (!firstName || !lastName || !cleanEmail || !password) {
      return res.status(400).json({ message: "Missing required fields." });
    }

    const userRecord = await admin.auth().createUser({
      email: cleanEmail,
      password,
      displayName: `${firstName} ${lastName}`,
      emailVerified: false,
    });

    await db.collection("users").doc(userRecord.uid).set({
      userId: userRecord.uid,
      firstName,
      lastName,
      email: cleanEmail,
      role: null,
      emailVerified: false,
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
      updatedAt: admin.firestore.FieldValue.serverTimestamp(),
    });

    await saveAndSendCode(cleanEmail, "signup");

    res.json({
      message: "Account created. Verification code sent.",
      userId: userRecord.uid,
      email: cleanEmail,
    });
  } catch (error) {
    console.error(error);

    if (error.code === "auth/email-already-exists") {
      return res.status(400).json({ message: "Email already exists." });
    }

    res.status(500).json({ message: "Sign up failed." });
  }
});

// Login
app.post("/auth/login", async (req, res) => {
  try {
    const { email } = req.body;
    const cleanEmail = normalizeEmail(email);

    if (!cleanEmail) {
      return res.status(400).json({ message: "Email is required." });
    }

    const userRecord = await admin.auth().getUserByEmail(cleanEmail);

    await saveAndSendCode(cleanEmail, "login");

    res.json({
      message: "Verification code sent.",
      userId: userRecord.uid,
      email: cleanEmail,
    });
  } catch (error) {
    console.error(error);
    res.status(401).json({ message: "Login failed. Check your email or password." });
  }
});

// Verify Code
app.post("/auth/verify-code", async (req, res) => {
  try {
    const { email, code, purpose } = req.body;

    const cleanEmail = normalizeEmail(email);
    const cleanPurpose = purpose || "login";

    if (!cleanEmail || !code) {
      return res.status(400).json({ message: "Email and code are required." });
    }

    const codeId = `${cleanEmail}_${cleanPurpose}`;
    const codeRef = db.collection("emailCodes").doc(codeId);
    const codeSnap = await codeRef.get();

    if (!codeSnap.exists) {
      return res.status(400).json({ message: "Verification code not found." });
    }

    const codeData = codeSnap.data();

    if (codeData.used) {
      return res.status(400).json({ message: "This code has already been used." });
    }

    if (Date.now() > codeData.expiresAt) {
      return res.status(400).json({ message: "Verification code expired." });
    }

    if (String(codeData.code) !== String(code).trim()) {
      return res.status(400).json({ message: "Invalid verification code." });
    }

    const userRecord = await admin.auth().getUserByEmail(cleanEmail);

    await admin.auth().updateUser(userRecord.uid, {
      emailVerified: true,
    });

    await db.collection("users").doc(userRecord.uid).set(
      {
        userId: userRecord.uid,
        email: cleanEmail,
        emailVerified: true,
        updatedAt: admin.firestore.FieldValue.serverTimestamp(),
      },
      { merge: true }
    );

    await codeRef.set({ used: true }, { merge: true });

    const userData = await getUserDoc(userRecord.uid);

    res.json({
      message: "Email verified successfully.",
      user: {
        userId: userRecord.uid,
        email: cleanEmail,
        firstName: userData?.firstName || "",
        lastName: userData?.lastName || "",
        role: userData?.role || null,
        emailVerified: true,
      },
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Verification failed." });
  }
});

// Select Role
app.post("/auth/select-role", async (req, res) => {
  try {
    const { userId, email, role } = req.body;

    if (!role || !["host", "customer"].includes(role)) {
      return res.status(400).json({ message: "Invalid role." });
    }

    let uid = userId;

    if (!uid && email) {
      const userRecord = await admin.auth().getUserByEmail(normalizeEmail(email));
      uid = userRecord.uid;
    }

    if (!uid) {
      return res.status(400).json({ message: "User ID is required." });
    }

    const userRef = db.collection("users").doc(uid);
    const userSnap = await userRef.get();
    const oldRole = userSnap.exists ? userSnap.data().role : null;

    if (oldRole && oldRole !== role) {
      return res.status(403).json({
        message: "This account already has another role.",
      });
    }

    await userRef.set(
      {
        role,
        updatedAt: admin.firestore.FieldValue.serverTimestamp(),
      },
      { merge: true }
    );

    const userData = await getUserDoc(uid);

    res.json({
      message: "Role saved successfully.",
      user: userData,
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Could not save role." });
  }
});

// Check Role
app.post("/auth/check-role", async (req, res) => {
  try {
    const { userId, email, requestedRole } = req.body;

    let uid = userId;

    if (!uid && email) {
      const userRecord = await admin.auth().getUserByEmail(normalizeEmail(email));
      uid = userRecord.uid;
    }

    if (!uid) {
      return res.status(400).json({ message: "User ID is required." });
    }

    const userData = await getUserDoc(uid);

    if (!userData) {
      return res.status(404).json({ message: "User profile not found." });
    }

    if (userData.role && requestedRole && userData.role !== requestedRole) {
      return res.status(403).json({
        message: "You are not allowed to access this role.",
      });
    }

    res.json({
      allowed: true,
      user: userData,
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Role check failed." });
  }
});

// Profile
app.get("/auth/profile", async (req, res) => {
  try {
    const { userId, email } = req.query;

    let uid = userId;

    if (!uid && email) {
      const userRecord = await admin.auth().getUserByEmail(normalizeEmail(email));
      uid = userRecord.uid;
    }

    if (!uid) {
      return res.status(400).json({ message: "User ID or email is required." });
    }

    const userData = await getUserDoc(uid);

    res.json({
      user: userData,
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Profile loading failed." });
  }
});

app.listen(PORT, () => {
  console.log(`Murshid server running on port ${PORT}`);
});