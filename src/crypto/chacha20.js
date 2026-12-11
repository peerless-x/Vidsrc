function load32LE(buf, offset) {
    return (buf[offset] | (buf[offset + 1] << 8) | (buf[offset + 2] << 16) | (buf[offset + 3] << 24)) >>> 0;
}

function store32LE(buf, offset, val) {
    buf[offset] = val & 0xff;
    buf[offset + 1] = (val >>> 8) & 0xff;
    buf[offset + 2] = (val >>> 16) & 0xff;
    buf[offset + 3] = (val >>> 24) & 0xff;
}

function chacha20QuarterRound(x, a, b, c, d) {
    x[a] = (x[a] + x[b]) >>> 0; x[d] = (x[d] ^ x[a]) >>> 0; x[d] = (x[d] << 16 | x[d] >>> 16) >>> 0;
    x[c] = (x[c] + x[d]) >>> 0; x[b] = (x[b] ^ x[c]) >>> 0; x[b] = (x[b] << 12 | x[b] >>> 20) >>> 0;
    x[a] = (x[a] + x[b]) >>> 0; x[d] = (x[d] ^ x[a]) >>> 0; x[d] = (x[d] << 8 | x[d] >>> 24) >>> 0;
    x[c] = (x[c] + x[d]) >>> 0; x[b] = (x[b] ^ x[c]) >>> 0; x[b] = (x[b] << 7 | x[b] >>> 25) >>> 0;
}

export function chacha20Block(key, nonce, counter) {
    const state = new Uint32Array(16);
    state[0] = 1634760805;
    state[1] = 857760878;
    state[2] = 2036477234;
    state[3] = 1797285236;
    for (let i = 0; i < 8; i++) {
        state[4 + i] = load32LE(key, i * 4);
    }
    state[12] = counter >>> 0;
    state[13] = load32LE(nonce, 0);
    state[14] = load32LE(nonce, 4);
    state[15] = load32LE(nonce, 8);

    const working = new Uint32Array(state);
    for (let i = 0; i < 10; i++) {
        chacha20QuarterRound(working, 0, 4, 8, 12);
        chacha20QuarterRound(working, 1, 5, 9, 13);
        chacha20QuarterRound(working, 2, 6, 10, 14);
        chacha20QuarterRound(working, 3, 7, 11, 15);
        chacha20QuarterRound(working, 0, 5, 10, 15);
        chacha20QuarterRound(working, 1, 6, 11, 12);
        chacha20QuarterRound(working, 2, 7, 8, 13);
        chacha20QuarterRound(working, 3, 4, 9, 14);
    }

    const out = new Uint8Array(64);
    for (let i = 0; i < 16; i++) {
        const val = (working[i] + state[i]) >>> 0;
        store32LE(out, i * 4, val);
    }
    return out;
}

export function xorKeys(first, second) {
    const key = new Uint8Array(32);
    for (let i = 0; i < 32; i++) key[i] = first[i] ^ second[i];
    return key;
}

export function decryptStreamUrls(ciphertext, key) {
    if (!(ciphertext instanceof Uint8Array) || ciphertext.length < 12) {
        throw new Error('Encrypted stream data is incomplete');
    }

    const nonce = ciphertext.slice(0, 12);
    const plaintext = ciphertext.slice(12);

    for (let offset = 0, counter = 0; offset < plaintext.length; offset += 64, counter++) {
        const block = chacha20Block(key, nonce, counter);
        const length = Math.min(64, plaintext.length - offset);
        for (let i = 0; i < length; i++) {
            plaintext[offset + i] ^= block[i];
        }
    }

    return plaintext;
}

export function isValidDecryptedUrls(bytes) {
    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    return /^https?:\/\//.test(text);
}

function hexToBytes(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
        bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
    }
    return bytes;
}

function base64ToBytes(base64) {
    const binString = atob(base64);
    return Uint8Array.from(binString, (m) => m.codePointAt(0));
}

export function decodeKeyCandidate(value) {
    if (typeof value !== 'string' || value.length === 0) return null;
    if (/^[0-9a-fA-F]{64}$/.test(value)) {
        return hexToBytes(value);
    }
    try {
        const decoded = base64ToBytes(value);
        return decoded.length === 32 ? decoded : null;
    } catch {
        return null;
    }
}
