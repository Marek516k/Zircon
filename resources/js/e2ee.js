const E2EE_WORDS = [
    "amber","anchor","apple","atlas","badge","bamboo","beach","beam","berry","bird",
    "blade","bloom","boat","book","bridge","bright","brook","brown","bundle","cabin",
    "candle","canyon","castle","cedar","cherry","cloud","clover","coral","crane","cream",
    "dawn","delta","diamond","drift","earth","ember","ferry","field","flame","forest",
    "garden","glass","grain","grove","harbor","hazel","hill","honey","island","ivory",
    "jade","jungle","lake","lantern","lemon","light","lily","maple","marble","meadow",
    "mist","moon","mountain","north","ocean","olive","orchard","pearl","pine","planet",
    "plum","prairie","prism","river","rose","ruby","sage","shore","silver","sky",
    "snow","stone","storm","summer","sunset","tiger","trail","tree","valley","violet",
    "water","wave","willow","winter","wolf","wood","zenith","zebra","acorn","alpine",
    "arrow","autumn","basin","bay","birch","blaze","blue","boulder","branch","breeze",
    "canvas","cap","cave","cedar","circle","coast","coin","comet","copper","cove",
    "crown","current","desk","dune","echo","edge","elm","ember","engine","falcon",
    "fern","frost","gale","gate","glacier","gold","grass","green","heart","hearth",
    "hero","home","ice","iris","iron","kite","lagoon","leaf","lightning","linen",
    "lotus","lucent","magic","mango","mantle","marina","mesh","mirror","night","north",
    "nova","oasis","opal","orbit","paper","passage","patch","peak","pepper","petal",
    "pixel","pond","portal","quiet","rain","rapid","reed","reef","ridge","ring",
    "rock","root","round","saffron","sand","satin","seed","shell","shield","shore",
    "signal","slate","solar","spark","spire","spruce","star","steel","stone","summit",
    "swift","tide","timber","toast","torch","tower","trail","tulip","umbra","valley",
    "velvet","vivid","warm","wind","wing","wisp","woodland","yellow","yonder","youth",
    "zephyr","zinc","arch","arrow","basil","brave","cinder","cliff","daisy","dance",
    "dream","drum","eagle","east","ember","evening","feather","fig","finch","flare",
    "fox","freedom","frost","future","garden","gentle","glade","glow","harvest","haven",
    "haven","hope","jasmine","joy","juniper","keeper","kind","knoll","larch","laurel",
    "legend","lime","lunar","luster","magic","maiden","mantle","marigold","meadow","metal"
];

function e2eeBase64(value) {
    const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function e2eeDecodeBase64(value) {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
    return Uint8Array.from(binary, character => character.charCodeAt(0));
}

function e2eeGenerateRecoveryPhrase() {
    const words = [];
    for (let index = 0; index < 24; index += 1) {
        const random = new Uint32Array(1);
        crypto.getRandomValues(random);
        words.push(E2EE_WORDS[random[0] % E2EE_WORDS.length]);
    }
    return words.join(" ");
}

async function e2eeDeriveRecoveryKey(phrase, salt) {
    const material = await crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(phrase.normalize("NFKD").trim()),
        "PBKDF2",
        false,
        ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: e2eeDecodeBase64(salt),
            iterations: 600_000,
            hash: "SHA-256"
        },
        material,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
    );
}

async function e2eeCreateAccountKey(recoveryPhrase) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const recoveryKey = await e2eeDeriveRecoveryKey(recoveryPhrase, e2eeBase64(salt));
    const keyPair = await crypto.subtle.generateKey(
        {
            name: "RSA-OAEP",
            modulusLength: 3072,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256"
        },
        true,
        ["encrypt", "decrypt"]
    );
    const publicKey = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
    const privateKey = await crypto.subtle.exportKey("jwk", keyPair.privateKey);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        recoveryKey,
        new TextEncoder().encode(JSON.stringify(privateKey))
    );
    return {
        publicKey: JSON.stringify(publicKey),
        privateKeyEnvelope: e2eeBase64(iv) + "." + e2eeBase64(ciphertext),
        salt: e2eeBase64(salt)
    };
}

async function e2eeUnlockAccountKey(envelope, recoveryPhrase, salt) {
    const recoveryKey = await e2eeDeriveRecoveryKey(recoveryPhrase, salt);
    const [ivValue, ciphertextValue] = envelope.split(".");
    const plaintext = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: e2eeDecodeBase64(ivValue) },
        recoveryKey,
        e2eeDecodeBase64(ciphertextValue)
    );
    return crypto.subtle.importKey(
        "jwk",
        JSON.parse(new TextDecoder().decode(plaintext)),
        { name: "RSA-OAEP", hash: "SHA-256" },
        false,
        ["decrypt"]
    );
}

async function e2eeCreateResourceKey() {
    return crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        true,
        ["encrypt", "decrypt"]
    );
}

async function e2eeWrapResourceKey(resourceKey, publicKeyJson) {
    const publicKey = await crypto.subtle.importKey(
        "jwk",
        JSON.parse(publicKeyJson),
        { name: "RSA-OAEP", hash: "SHA-256" },
        false,
        ["encrypt"]
    );
    const rawKey = await crypto.subtle.exportKey("raw", resourceKey);
    return e2eeBase64(await crypto.subtle.encrypt(
        { name: "RSA-OAEP" },
        publicKey,
        rawKey
    ));
}

async function e2eeUnwrapResourceKey(wrappedKey, privateKey) {
    const rawKey = await crypto.subtle.decrypt(
        { name: "RSA-OAEP" },
        privateKey,
        e2eeDecodeBase64(wrappedKey)
    );
    return crypto.subtle.importKey(
        "raw",
        rawKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
    );
}

async function e2eeCreateDeviceKeyPair() {
    return crypto.subtle.generateKey(
        {
            name: "RSA-OAEP",
            modulusLength: 3072,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256"
        },
        true,
        ["encrypt", "decrypt"]
    );
}

async function e2eeWrapAccountPrivateKey(accountPrivateKey, devicePublicKeyJson) {
    const devicePublicKey = await crypto.subtle.importKey(
        "jwk",
        JSON.parse(devicePublicKeyJson),
        { name: "RSA-OAEP", hash: "SHA-256" },
        false,
        ["encrypt"]
    );
    const privateKey = await crypto.subtle.exportKey("pkcs8", accountPrivateKey);
    return e2eeBase64(await crypto.subtle.encrypt(
        { name: "RSA-OAEP" },
        devicePublicKey,
        privateKey
    ));
}

async function e2eeUnwrapAccountPrivateKey(wrappedKey, devicePrivateKey) {
    const privateKey = await crypto.subtle.decrypt(
        { name: "RSA-OAEP" },
        devicePrivateKey,
        e2eeDecodeBase64(wrappedKey)
    );
    return crypto.subtle.importKey(
        "pkcs8",
        privateKey,
        { name: "RSA-OAEP", hash: "SHA-256" },
        false,
        ["decrypt"]
    );
}

async function e2eeExportPublicKey(keyPair) {
    return JSON.stringify(await crypto.subtle.exportKey("jwk", keyPair.publicKey));
}

async function e2eeExportPrivateKey(keyPair) {
    return JSON.stringify(await crypto.subtle.exportKey("jwk", keyPair.privateKey));
}

async function e2eeImportPrivateDeviceKey(value) {
    return crypto.subtle.importKey(
        "jwk",
        JSON.parse(value),
        { name: "RSA-OAEP", hash: "SHA-256" },
        false,
        ["decrypt"]
    );
}

async function e2eeImportPublicDeviceKey(value) {
    return crypto.subtle.importKey(
        "jwk",
        JSON.parse(value),
        { name: "RSA-OAEP", hash: "SHA-256" },
        false,
        ["encrypt"]
    );
}

async function e2eeEncryptText(text, resourceKey) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        resourceKey,
        new TextEncoder().encode(text)
    );
    return e2eeBase64(iv) + "." + e2eeBase64(ciphertext);
}

async function e2eeDecryptText(payload, resourceKey) {
    const [ivValue, ciphertextValue] = payload.split(".");
    const plaintext = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: e2eeDecodeBase64(ivValue) },
        resourceKey,
        e2eeDecodeBase64(ciphertextValue)
    );
    return new TextDecoder().decode(plaintext);
}

async function e2eeEncryptBytes(bytes, resourceKey) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        resourceKey,
        bytes
    );
    return e2eeBase64(iv) + "." + e2eeBase64(ciphertext);
}

async function e2eeDecryptBytes(payload, resourceKey) {
    const [ivValue, ciphertextValue] = payload.split(".");
    return crypto.subtle.decrypt(
        { name: "AES-GCM", iv: e2eeDecodeBase64(ivValue) },
        resourceKey,
        e2eeDecodeBase64(ciphertextValue)
    );
}
