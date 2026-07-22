import express from 'express';
import cors from 'cors';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import type {
  RegistrationResponseJSON,
  AuthenticationResponseJSON,
} from '@simplewebauthn/server';

const app = express();

app.use(express.json());
app.use(cors({
  origin: true,
  credentials: true,
}));

// In-memory databases
// Warning: This will be reset on Vercel cold starts.
// Use Vercel KV, Supabase, or another DB for production.

// users: { id: string, username: string, credentials: any[] }
const users: Record<string, any> = {};
// current challenges: userId -> challenge
const currentChallenges: Record<string, string> = {};

// Default rpID and Origin (fallback if not provided by request headers)
const RP_NAME = 'SimpleWebAuthn iOS Test';

// Helper to determine RP ID from the request hostname
function getRPID(req: express.Request): string {
  // e.g. "my-app.vercel.app" or "localhost"
  const hostname = req.hostname;
  if (hostname.endsWith('kids-e-navi.jp')) {
    // 異なるサブドメイン間でパスキーを共有するために親ドメインを指定
    return 'app.kids-e-navi.jp';
  }
  return hostname;
}

// Helper to determine expected origin
function getExpectedOrigin(req: express.Request): string | string[] {
  const hostname = req.hostname;
  if (hostname === 'localhost' || hostname === '127.0.0.1') {
    return ['http://localhost:3000', 'http://localhost:3001'];
  }
  if (hostname.endsWith('kids-e-navi.jp')) {
    // iOSアプリはRP IDとして使われたドメインをOriginとして返すため、
    // APIのリクエスト先が sub.app であっても、Originは https://app.kids-e-navi.jp になります。
    return [
      `https://${hostname}`, 
      'https://app.kids-e-navi.jp'
    ];
  }
  return `https://${hostname}`;
}

// ----------------------------------------------------
// Registration
// ----------------------------------------------------

app.post('/api/register/generate', async (req, res) => {
  const { username } = req.body;
  if (!username) {
    return res.status(400).json({ error: 'Username is required' });
  }

  // Find or create user
  let user = Object.values(users).find(u => u.username === username);
  if (!user) {
    user = {
      id: `user_${Date.now()}_${Math.floor(Math.random() * 1000)}`,
      username,
      credentials: [],
    };
    users[user.id] = user;
  }

  const rpID = getRPID(req);

  try {
    const options = await generateRegistrationOptions({
      rpName: RP_NAME,
      rpID,
      userID: new Uint8Array(Buffer.from(user.id)),
      userName: user.username,
      // Don't prompt users for their authenticator if they already registered it
      excludeCredentials: user.credentials.map((cred: any) => ({
        id: cred.credentialID,
        type: 'public-key',
        transports: cred.transports,
      })),
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'preferred',
      },
      // iOS / Apple platform requires careful attestation, 'none' is safest for passkeys
      attestationType: 'none',
    });

    // Save challenge for this user
    currentChallenges[user.id] = options.challenge;

    // Return options to client, including userId so they can send it back on verify
    // In a real app, userId should be in a session cookie or JWT
    res.json({ options, userId: user.id });
  } catch (error: any) {
    console.error('Registration generate error:', error);
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/register/verify', async (req, res) => {
  const { userId, response } = req.body;

  const user = users[userId];
  if (!user) {
    return res.status(400).json({ error: 'User not found' });
  }

  const expectedChallenge = currentChallenges[user.id];
  if (!expectedChallenge) {
    return res.status(400).json({ error: 'Challenge not found' });
  }

  try {
    const verification = await verifyRegistrationResponse({
      response: response as RegistrationResponseJSON,
      expectedChallenge,
      expectedOrigin: getExpectedOrigin(req),
      expectedRPID: getRPID(req),
    });

    const { verified, registrationInfo } = verification;

    if (verified && registrationInfo) {
      const { credential } = registrationInfo;

      // Save the credential to the user
      user.credentials.push({
        credentialID: credential.id,
        credentialPublicKey: credential.publicKey,
        counter: credential.counter,
        transports: credential.transports || response.response.transports,
      });

      // Clear challenge
      delete currentChallenges[user.id];

      return res.json({ verified: true });
    }
  } catch (error: any) {
    console.error('Registration verify error:', error);
    return res.status(400).json({ error: error.message });
  }

  res.status(400).json({ verified: false });
});

// ----------------------------------------------------
// Authentication
// ----------------------------------------------------

app.post('/api/login/generate', async (req, res) => {
  const { username } = req.body;
  if (!username) {
    return res.status(400).json({ error: 'Username is required' });
  }

  const user = Object.values(users).find(u => u.username === username);
  if (!user) {
    return res.status(400).json({ error: 'User not found' });
  }

  const rpID = getRPID(req);

  try {
    const options = await generateAuthenticationOptions({
      rpID,
      allowCredentials: user.credentials.map((cred: any) => ({
        id: cred.credentialID,
        type: 'public-key',
        transports: cred.transports,
      })),
      userVerification: 'preferred',
    });

    // Save challenge
    currentChallenges[user.id] = options.challenge;

    res.json({ options, userId: user.id });
  } catch (error: any) {
    console.error('Login generate error:', error);
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/login/verify', async (req, res) => {
  const { userId, response } = req.body;

  const user = users[userId];
  if (!user) {
    return res.status(400).json({ error: 'User not found' });
  }

  const expectedChallenge = currentChallenges[user.id];
  if (!expectedChallenge) {
    return res.status(400).json({ error: 'Challenge not found' });
  }

  // Find the matching credential
  const authenticator = user.credentials.find(
    (cred: any) => cred.credentialID === response.id
  );

  if (!authenticator) {
    return res.status(400).json({ error: 'Authenticator not found for this user' });
  }

  try {
    const verification = await verifyAuthenticationResponse({
      response: response as AuthenticationResponseJSON,
      expectedChallenge,
      expectedOrigin: getExpectedOrigin(req),
      expectedRPID: getRPID(req),
      credential: {
        id: authenticator.credentialID,
        publicKey: authenticator.credentialPublicKey,
        counter: authenticator.counter,
        transports: authenticator.transports,
      },
    });

    const { verified, authenticationInfo } = verification;

    if (verified) {
      // Update counter
      authenticator.counter = authenticationInfo.newCounter;
      // Clear challenge
      delete currentChallenges[user.id];

      return res.json({ verified: true });
    }
  } catch (error: any) {
    console.error('Login verify error:', error);
    return res.status(400).json({ error: error.message });
  }

  res.status(400).json({ verified: false });
});

// A simple healthcheck endpoint
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', rpID: getRPID(req) });
});

export default app;
