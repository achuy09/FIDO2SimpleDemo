import express from 'express';
import mysql from 'mysql2/promise';
import cors from 'cors';
import crypto from 'crypto';
import session from 'express-session';
import { Fido2Lib } from 'fido2-lib';
import cbor from 'cbor';

const app = express();

app.use(cors({
  origin: 'http://localhost:3000',
  credentials: true
}));

app.use(express.json()); 

app.use(session({
  secret: 'fido2',
  resave: false,
  saveUninitialized: true,
  cookie: {
    httpOnly: true,
    secure: false
  }
}));

const pool = mysql.createPool({
  host: 'localhost',
  user: 'root',
  password: 'root',
  database: 'webp',
  waitForConnections: true,
  connectionLimit: 10
});

const RP_ID = "localhost";
const ORIGIN = "http://localhost:3000";

const f2l = new Fido2Lib({
  timeout: 60000,
  rpId: RP_ID,
  rpName: "FIDO app",
  challengeSize: 32,
  attestation: "none",
  cryptoParams: [-7, -257]
});
0
pool.getConnection()
  .then(conn => {
    console.log('Connected to MySQL');
    conn.release();
  })
  .catch(err => {
    console.error('Database connection failed:', err);
  });

app.post('/auth/register-begin', async (req, res) => {
  try {
    const { username } = req.body;

    if (!username)
      return res.status(400).json({ error: 'Username required' });

    const [existing] = await pool.query(
      'SELECT id FROM users WHERE username = ?',
      [username]
    );

    if (existing.length > 0)
      return res.status(400).json({ error: 'Username already exists' });

    const userId = crypto.randomBytes(32);

    const registrationOptions = await f2l.attestationOptions();

    registrationOptions.user = {
      id: userId.toString('base64'),
      name: username,
      displayName: username
    };

    registrationOptions.challenge = Buffer
      .from(registrationOptions.challenge)
      .toString('base64');

    registrationOptions.authenticatorSelection = {
      //requireResidentKey: true,
      residentKey: "discouraged",
      userVerification: "preferred"
    };

    req.session.challenge = registrationOptions.challenge;
    req.session.username = username;
    req.session.userId = userId.toString('base64');

    res.json(registrationOptions);

  } catch (error) {
    console.error(error);
    res.status(400).json({ error: error.message });
  }
});

app.post('/auth/register-complete', async (req, res) => {
  try {
    const { id, rawId, response } = req.body;

    if (!req.session.challenge || !req.session.username)
      return res.status(400).json({ error: 'Session expired' });

    const attestationExpectations = {
      challenge: req.session.challenge,
      origin: ORIGIN,
      factor: "either"
    };

    const clientDataJSON = new Uint8Array(
      Buffer.from(response.clientDataJSON, 'base64')
    ).buffer;

    const attestationObject = new Uint8Array(
      Buffer.from(response.attestationObject, 'base64')
    ).buffer;

    const attestationResult = await f2l.attestationResult({
      rawId: new Uint8Array(Buffer.from(rawId, 'base64')).buffer,
      id,
      response: {
        attestationObject,
        clientDataJSON
      }
    }, attestationExpectations);

    const cosePublicKey = attestationResult.authnrData.get("credentialPublicKeyCose");
    const pemPublicKey = attestationResult.authnrData.get("credentialPublicKeyPem");

    const coseStruct = cbor.decodeFirstSync(cosePublicKey);

    console.log("==== COSE STRUCTURE ====");
    console.log(coseStruct);
    console.log("==== PEM PUBLIC KEY ====");
    console.log(pemPublicKey);

    const credentialId = Buffer.from(rawId, 'base64');
    const counter = attestationResult.authnrData.get('counter');

    const connection = await pool.getConnection();

    try {
      await connection.beginTransaction();

      const [userResult] = await connection.query(
        'INSERT INTO users (username, user_id) VALUES (?, ?)',
        [req.session.username, req.session.userId]
      );

      await connection.query(
        `INSERT INTO credentials 
        (user_id, credential_id, public_key, counter, created_at) 
        VALUES (?, ?, ?, ?, NOW())`,
        [userResult.insertId, credentialId, pemPublicKey, counter]
      );

      await connection.commit();

      delete req.session.challenge;
      delete req.session.userId;

      res.json({ ok: true });

    } catch (err) {
      await connection.rollback();
      throw err;
    } finally {
      connection.release();
    }

  } catch (error) {
    console.error(error);
    res.status(400).json({ error: error.message });
  }
});

app.post('/auth/login-begin', async (req, res) => {
  try {
    const { username } = req.body;

    if (!username)
      return res.status(400).json({ error: 'Username required' });

    const [users] = await pool.query(
      `SELECT u.id, u.username, c.credential_id 
       FROM users u 
       LEFT JOIN credentials c ON u.id = c.user_id 
       WHERE u.username = ?`,
      [username]
    );

    if (users.length === 0)
      return res.status(404).json({ error: 'User not found' });

    const userCredRows = users.filter(r => r.credential_id);

    if (userCredRows.length === 0)
      return res.status(400).json({ error: 'No credentials registered' });

    req.session.userDbId = users[0].id;
    req.session.username = username;

    const assertionOptions = await f2l.assertionOptions();

    assertionOptions.allowCredentials = userCredRows.map(row => ({
      id: row.credential_id.toString('base64'),
      type: 'public-key',
      transports: ['usb', 'nfc', 'ble', 'internal', 'hybrid']
    }));

    assertionOptions.challenge = Buffer
      .from(assertionOptions.challenge)
      .toString('base64');

    req.session.challenge = assertionOptions.challenge;

    res.json(assertionOptions);

  } catch (error) {
    console.error(error);
    res.status(400).json({ error: error.message });
  }
});

app.post('/auth/login-complete', async (req, res) => {
  try {
    const { id, rawId, response } = req.body;

    if (!req.session.challenge || !req.session.userDbId)
      return res.status(400).json({ error: 'Session expired' });

    const [credentials] = await pool.query(
      `SELECT c.*, u.username 
       FROM credentials c 
       JOIN users u ON c.user_id = u.id 
       WHERE c.credential_id = ? AND c.user_id = ?`,
      [Buffer.from(rawId, 'base64'), req.session.userDbId]
    );

    if (credentials.length === 0)
      return res.status(404).json({ error: 'Credential not found' });

    const credential = credentials[0];

    const assertionExpectations = {
      challenge: req.session.challenge,
      origin: ORIGIN,
      factor: "either",
      publicKey: credential.public_key,
      prevCounter: credential.counter,
      userHandle: null
    };

    const clientDataJSON = new Uint8Array(
      Buffer.from(response.clientDataJSON, 'base64')
    ).buffer;

    const authenticatorData = new Uint8Array(
      Buffer.from(response.authenticatorData, 'base64')
    ).buffer;

    const signature = new Uint8Array(
      Buffer.from(response.signature, 'base64')
    ).buffer;

    const assertionResult = await f2l.assertionResult({
      rawId: new Uint8Array(Buffer.from(rawId, 'base64')).buffer,
      id,
      response: {
        authenticatorData,
        clientDataJSON,
        signature
      }
    }, assertionExpectations);

    const newCounter = assertionResult.authnrData.get('counter');

    await pool.query(
      'UPDATE credentials SET counter = ? WHERE credential_id = ?',
      [newCounter, credential.credential_id]
    );

    delete req.session.challenge;
    delete req.session.userDbId;

    res.json({
      ok: true,
      username: credential.username
    });

  } catch (error) {
    console.error(error);
    res.status(400).json({ error: error.message });
  }
});


app.use(express.static('.'));

app.listen(3000, () => {
  console.log('Server running on http://localhost:3000');
});