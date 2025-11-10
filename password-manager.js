"use strict";

/********* External Imports ********/

const { stringToBuffer, bufferToString, encodeBuffer, decodeBuffer, getRandomBytes } = require("./lib");
const { subtle } = require('crypto').webcrypto;

/********* Constants ********/

const PBKDF2_ITERATIONS = 100000; // number of iterations for PBKDF2 algorithm
const MAX_PASSWORD_LENGTH = 64;   // we can assume no password is longer than this many characters

/********* Implementation ********/
class Keychain {
  /**
   * Initializes the keychain using the provided information. Note that external
   * users should likely never invoke the constructor directly and instead use
   * either Keychain.init or Keychain.load. 
   * Arguments:
   *  You may design the constructor with any parameters you would like. 
   * Return Type: void
   */
  constructor({ salt, kvs, hmacKey, aesKey }) {
    // Public data
    this.data = {
      salt: salt, // base64 string
      kvs: kvs || {} // { hmac(domain): encrypted password blob }
    };
    // Private secrets
    this.secrets = {
      hmacKey: hmacKey, // CryptoKey
      aesKey: aesKey // CryptoKey
    };
  }

  /** 
    * Creates an empty keychain with the given password.
    *
    * Arguments:
    *   password: string
    * Return Type: void
    */
  static async init(password) {
    // Generate random salt
    const salt = encodeBuffer(getRandomBytes(16));
    // Derive master key
    const masterKey = await Keychain.#deriveMasterKey(password, salt);
    // Derive subkeys
    const hmacKey = await Keychain.#deriveHMACKey(masterKey);
    const aesKey = await Keychain.#deriveAESKey(masterKey);
    return new Keychain({ salt, kvs: {}, hmacKey, aesKey });
  }

  /**
    * Loads the keychain state from the provided representation (repr). The
    * repr variable will contain a JSON encoded serialization of the contents
    * of the KVS (as returned by the dump function). The trustedDataCheck
    * is an *optional* SHA-256 checksum that can be used to validate the 
    * integrity of the contents of the KVS. If the checksum is provided and the
    * integrity check fails, an exception should be thrown. You can assume that
    * the representation passed to load is well-formed (i.e., it will be
    * a valid JSON object).Returns a Keychain object that contains the data
    * from repr. 
    *
    * Arguments:
    *   password:           string
    *   repr:               string
    *   trustedDataCheck: string
    * Return Type: Keychain
    */
  static async load(password, repr, trustedDataCheck) {
    // Parse representation
    let obj;
    try {
      obj = JSON.parse(repr);
    } catch (e) {
      throw "Invalid serialization";
    }
    // Check for salt
    if (!obj.salt || !obj.kvs) throw "Missing salt or kvs";
    // Check integrity if checksum provided
    if (trustedDataCheck !== undefined) {
      const hash = await subtle.digest("SHA-256", stringToBuffer(repr));
      const hashB64 = encodeBuffer(hash);
      if (hashB64 !== trustedDataCheck) throw "Integrity check failed";
    }
    // Derive keys
    const masterKey = await Keychain.#deriveMasterKey(password, obj.salt);
    const hmacKey = await Keychain.#deriveHMACKey(masterKey);
    const aesKey = await Keychain.#deriveAESKey(masterKey);
    // Try to decrypt all entries to verify password
    for (const tag in obj.kvs) {
      const entry = obj.kvs[tag];
      try {
        await Keychain.#decryptEntry(entry, aesKey, tag);
      } catch (e) {
        throw "Incorrect password or corrupted entry";
      }
    }
    return new Keychain({ salt: obj.salt, kvs: obj.kvs, hmacKey, aesKey });
  }

  /**
    * Returns a JSON serialization of the contents of the keychain that can be 
    * loaded back using the load function. The return value should consist of
    * an array of two strings:
    *   arr[0] = JSON encoding of password manager
    *   arr[1] = SHA-256 checksum (as a string)
    * As discussed in the handout, the first element of the array should contain
    * all of the data in the password manager. The second element is a SHA-256
    * checksum computed over the password manager to preserve integrity.
    *
    * Return Type: array
    */
  async dump() {
    // Only serialize public data
    const obj = {
      salt: this.data.salt,
      kvs: this.data.kvs
    };
    const json = JSON.stringify(obj);
    const hash = await subtle.digest("SHA-256", stringToBuffer(json));
    const hashB64 = encodeBuffer(hash);
    return [json, hashB64];
  }

  /**
    * Fetches the data (as a string) corresponding to the given domain from the KVS.
    * If there is no entry in the KVS that matches the given domain, then return
    * null.
    *
    * Arguments:
    *   name: string
    * Return Type: Promise<string>
    */
  async get(name) {
    const tag = await Keychain.#hmacTag(this.secrets.hmacKey, name);
    const entry = this.data.kvs[tag];
    if (!entry) return null;
    try {
      const pw = await Keychain.#decryptEntry(entry, this.secrets.aesKey, tag);
      return pw;
    } catch (e) {
      throw "Swap attack detected or corrupted entry";
    }
  }

  /** 
  * Inserts the domain and associated data into the KVS. If the domain is
  * already in the password manager, this method should update its value. If
  * not, create a new entry in the password manager.
  *
  * Arguments:
  *   name: string
  *   value: string
  * Return Type: void
  */
  async set(name, value) {
    // Pad password to MAX_PASSWORD_LENGTH
    let padded = value.padEnd(MAX_PASSWORD_LENGTH, '\0');
    const tag = await Keychain.#hmacTag(this.secrets.hmacKey, name);
    // Encrypt
    const entry = await Keychain.#encryptEntry(padded, this.secrets.aesKey, tag);
    this.data.kvs[tag] = entry;
  }

  /**
    * Removes the record with name from the password manager. Returns true
    * if the record with the specified name is removed, false otherwise.
    *
    * Arguments:
    *   name: string
    * Return Type: Promise<boolean>
  */
  async remove(name) {
    const tag = await Keychain.#hmacTag(this.secrets.hmacKey, name);
    if (this.data.kvs[tag]) {
      delete this.data.kvs[tag];
      return true;
    }
    return false;
  }
  // --- Private helpers ---
  static async #deriveMasterKey(password, salt) {
    // Import password as key
    const pwKey = await subtle.importKey(
      "raw",
      stringToBuffer(password),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    // Derive master key
    return await subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: decodeBuffer(salt),
        iterations: PBKDF2_ITERATIONS,
        hash: "SHA-256"
      },
      pwKey,
      { name: "HMAC", hash: "SHA-256", length: 256 },
      true,
      ["sign"]
    );
  }

  static async #deriveHMACKey(masterKey) {
    // HMAC(masterKey, "hmac")
    const tag = await subtle.sign("HMAC", masterKey, stringToBuffer("hmac"));
    return await subtle.importKey(
      "raw",
      tag,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
  }

  static async #deriveAESKey(masterKey) {
    // HMAC(masterKey, "aes")
    const tag = await subtle.sign("HMAC", masterKey, stringToBuffer("aes"));
    return await subtle.importKey(
      "raw",
      tag,
      "AES-GCM",
      false,
      ["encrypt", "decrypt"]
    );
  }

  static async #hmacTag(hmacKey, name) {
    const mac = await subtle.sign("HMAC", hmacKey, stringToBuffer(name));
    return encodeBuffer(mac);
  }

  static async #encryptEntry(paddedPassword, aesKey, tag) {
    // IV: random 12 bytes
    const iv = getRandomBytes(12);
    // Associated data: tag
    const enc = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: iv,
        additionalData: stringToBuffer(tag),
        tagLength: 128
      },
      aesKey,
      stringToBuffer(paddedPassword)
    );
    return {
      iv: encodeBuffer(iv),
      ciphertext: encodeBuffer(enc)
    };
  }

  static async #decryptEntry(entry, aesKey, tag) {
    try {
      const iv = decodeBuffer(entry.iv);
      const ciphertext = decodeBuffer(entry.ciphertext);
      const dec = await subtle.decrypt(
        {
          name: "AES-GCM",
          iv: iv,
          additionalData: stringToBuffer(tag),
          tagLength: 128
        },
        aesKey,
        ciphertext
      );
      // Remove padding
      return bufferToString(dec).replace(/\0+$/, "");
    } catch (e) {
      throw "Decryption failed";
    }
  }
};

module.exports = { Keychain }
