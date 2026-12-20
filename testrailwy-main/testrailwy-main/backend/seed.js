import mongoose from "mongoose";
import "dotenv/config";
import User from "./src/models/User.js";
import { sealField, emailLookupHash } from "./src/lib/crypto/dbcrypto.js";
import { loadMasterKey } from "./src/lib/crypto/keys.js";

const users = [
  {
    fullName: "Ahmed Hassan",
    email: "ahmed@test.com",
    bio: "Egyptian Arabic speaker looking to improve my English",
    nativeLanguage: "arabic",
    learningLanguage: "english",
    location: "Cairo, Egypt",
  },
  {
    fullName: "Sofia Martinez",
    email: "sofia@test.com",
    bio: "Native Spanish speaker from Mexico, learning English",
    nativeLanguage: "spanish",
    learningLanguage: "english",
    location: "Mexico City, Mexico",
  },
  {
    fullName: "Jean-Pierre Dubois",
    email: "jean@test.com",
    bio: "French native, practicing Spanish for travel",
    nativeLanguage: "french",
    learningLanguage: "spanish",
    location: "Paris, France",
  },
  {
    fullName: "Hiroshi Tanaka",
    email: "hiroshi@test.com",
    bio: "Japanese speaker learning English and French",
    nativeLanguage: "japanese",
    learningLanguage: "english",
    location: "Tokyo, Japan",
  },
  {
    fullName: "Maria Schmidt",
    email: "maria@test.com",
    bio: "German native, learning French for work",
    nativeLanguage: "german",
    learningLanguage: "french",
    location: "Berlin, Germany",
  },
  {
    fullName: "John Smith",
    email: "john@test.com",
    bio: "American looking for Arabic language partners",
    nativeLanguage: "english",
    learningLanguage: "arabic",
    location: "New York, USA",
  },
];

// Never hardcode demo passwords: require an explicit, long password from env.
const SEED_PASSWORD = process.env.SEED_PASSWORD || "";
if (SEED_PASSWORD.length < 12) {
  console.error("SEED_PASSWORD env var is required (minimum 12 characters). Aborting.");
  process.exit(1);
}

async function seed() {
  try {
    // make sure the master key (encryption at rest) is loaded
    loadMasterKey();

    await mongoose.connect(process.env.MONGO_URI);
    console.log("Connected to MongoDB");

    const existing = await User.countDocuments();
    if (existing > 1) {
      console.log(`Database already has ${existing} users. Skipping seed.`);
      await mongoose.disconnect();
      return;
    }

    for (const user of users) {
      const idx = Math.floor(Math.random() * 100) + 1;
      // fields that contain sensitive data are stored encrypted at rest
      await User.create({
        fullName: user.fullName,
        emailHmac: emailLookupHash(user.email),
        emailEnc: sealField("email", user.email),
        password: SEED_PASSWORD,
        bioEnc: sealField("bio", user.bio),
        locationEnc: sealField("location", user.location),
        nativeLanguage: user.nativeLanguage,
        learningLanguage: user.learningLanguage,
        isOnboarded: true,
        profilePic: `https://avatar.iran.liara.run/public/${idx}.png`,
      });
      console.log(`Created user: ${user.fullName}`);
    }

    console.log("\nSeed complete! Users must verify their email before they can sign in.");
    await mongoose.disconnect();
  } catch (error) {
    console.error("Seed error:", error);
    process.exit(1);
  }
}

seed();
