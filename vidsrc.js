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

function chacha20Block(key, nonce, counter) {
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

function readUnsignedLEB128(bytes, state) {
    let value = 0;
    let shift = 0;
    while (state.offset < bytes.length) {
        const byte = bytes[state.offset++];
        value |= (byte & 0x7f) << shift;
        shift += 7;
        if ((byte & 0x80) === 0) return value >>> 0;
    }
    throw new Error('Truncated WASM data section');
}

function readSignedLEB128(bytes, offset) {
    let value = 0;
    let shift = 0;
    let byte;
    do {
        if (offset >= bytes.length) throw new Error('Truncated signed LEB128');
        byte = bytes[offset++];
        value |= (byte & 0x7f) << shift;
        shift += 7;
    } while ((byte & 0x80) !== 0);

    if (shift < 32 && (byte & 0x40) !== 0) value |= -(1 << shift);
    return { value: value | 0, offset };
}

function readLEB128(bytes, offset) {
    let value = 0;
    let shift = 0;
    let byte;
    do {
        if (offset >= bytes.length) throw new Error('Truncated LEB128');
        byte = bytes[offset++];
        value |= (byte & 0x7f) << shift;
        shift += 7;
    } while ((byte & 0x80) !== 0);
    return { value: value >>> 0, offset };
}

function findChaChaKeyOffsets(wasmBytes) {
    for (let offset = 0; offset + 12 < wasmBytes.length;) {
        if (wasmBytes[offset] !== 0x41) {
            offset++;
            continue;
        }

        const firstConst = readSignedLEB128(wasmBytes, offset + 1);
        if (firstConst.value !== 0 || wasmBytes[firstConst.offset] !== 0x28) {
            offset++;
            continue;
        }

        let cursor = firstConst.offset + 1;
        const firstAlign = readLEB128(wasmBytes, cursor);
        cursor = firstAlign.offset;
        const firstOffset = readLEB128(wasmBytes, cursor);
        cursor = firstOffset.offset;
        if (wasmBytes[cursor] !== 0x41) {
            offset++;
            continue;
        }

        const secondConst = readSignedLEB128(wasmBytes, cursor + 1);
        cursor = secondConst.offset;
        if (wasmBytes[cursor] !== 0x28) {
            offset++;
            continue;
        }

        cursor++;
        const secondAlign = readLEB128(wasmBytes, cursor);
        cursor = secondAlign.offset;
        const secondOffset = readLEB128(wasmBytes, cursor);
        cursor = secondOffset.offset;
        if (wasmBytes[cursor] === 0x73) {
            return { first: firstConst.value, second: secondConst.value };
        }

        offset++;
    }

    throw new Error('Could not locate ChaCha key offsets in WASM bytecode');
}

function readWasmDataBlocks(wasmBytes) {
    if (!(wasmBytes instanceof Uint8Array) || wasmBytes.length < 8 ||
        wasmBytes[0] !== 0x00 || wasmBytes[1] !== 0x61 ||
        wasmBytes[2] !== 0x73 || wasmBytes[3] !== 0x6d) {
        throw new Error('Invalid WASM binary');
    }

    const blocks = [];
    for (let sectionOffset = 8; sectionOffset < wasmBytes.length;) {
        const sectionId = wasmBytes[sectionOffset++];
        const sizeState = { offset: sectionOffset };
        const sectionSize = readUnsignedLEB128(wasmBytes, sizeState);
        sectionOffset = sizeState.offset;
        const sectionEnd = sectionOffset + sectionSize;

        if (sectionId === 11) {
            const state = { offset: sectionOffset };
            const segmentCount = readUnsignedLEB128(wasmBytes, state);
            for (let i = 0; i < segmentCount && state.offset < sectionEnd; i++) {
                const flags = readUnsignedLEB128(wasmBytes, state);
                if (flags !== 0) throw new Error('Unexpected WASM data segment flags');

                if (wasmBytes[state.offset++] !== 0x41) throw new Error('Unexpected WASM data offset expression');
                const offsetState = { offset: state.offset };
                const offset = readUnsignedLEB128(wasmBytes, offsetState);
                state.offset = offsetState.offset;
                if (wasmBytes[state.offset++] !== 0x0b) throw new Error('Invalid WASM data offset expression');

                const byteLength = readUnsignedLEB128(wasmBytes, state);
                if (state.offset + byteLength > sectionEnd) throw new Error('Truncated WASM data segment');
                const bytes = wasmBytes.slice(state.offset, state.offset + byteLength);
                state.offset += byteLength;

                if (bytes.length >= 32) {
                    for (let blockOffset = 0; blockOffset + 32 <= bytes.length; blockOffset += 32) {
                        blocks.push({ offset, bytes: bytes.slice(blockOffset, blockOffset + 32) });
                    }
                }
            }
        }

        sectionOffset = sectionEnd;
    }

    return blocks;
}

function xorKeys(first, second) {
    const key = new Uint8Array(32);
    for (let i = 0; i < 32; i++) key[i] = first[i] ^ second[i];
    return key;
}

function decryptStreamUrls(ciphertext, key) {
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

function isValidDecryptedUrls(bytes) {
    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    return /^https?:\/\//.test(text);
}

function decodeKeyCandidate(value) {
    if (typeof value !== 'string' || value.length === 0) return null;
    if (/^[0-9a-fA-F]{64}$/.test(value)) {
        return Uint8Array.from(Buffer.from(value, 'hex'));
    }
    try {
        const decoded = Buffer.from(value, 'base64');
        return decoded.length === 32 ? Uint8Array.from(decoded) : null;
    } catch {
        return null;
    }
}

class CookieJar {
    constructor() {
        this.cookies = new Map();
    }

    update(response) {
        const setCookie = typeof response.headers.getSetCookie === 'function'
            ? response.headers.getSetCookie()
            : (response.headers.get('set-cookie') || '').split(/,(?=[^;,]+=)/);
        for (const entry of setCookie) {
            const pair = entry.split(';', 1)[0];
            const separator = pair.indexOf('=');
            if (separator <= 0) continue;
            const name = pair.slice(0, separator).trim();
            const value = pair.slice(separator + 1).trim();
            this.cookies.set(name, value);
        }
    }

    header() {
        return Array.from(this.cookies, ([name, value]) => `${name}=${value}`).join('; ');
    }
}

async function loadImagePixels(url, cookies, referer) {
    const sharp = require('sharp');
    const response = await fetch(url, {
        headers: {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Referer': referer,
            'Cookie': cookies.header()
        }
    });
    if (!response.ok) throw new Error(`CAPTCHA image request failed: ${response.status}`);
    cookies.update(response);
    const buffer = Buffer.from(await response.arrayBuffer());
    const { data, info } = await sharp(buffer).removeAlpha().greyscale().raw().toBuffer({ resolveWithObject: true });
    return { data: new Uint8Array(data), width: info.width, height: info.height };
}

function matchTemplate(background, piece) {
    let bestX = 0;
    let bestScore = -Infinity;
    const stripY = 0;

    for (let y = 0; y <= background.height - piece.height; y++) {
        for (let x = 0; x <= background.width - piece.width; x++) {
            let pieceMean = 0;
            let bgMean = 0;
            let count = 0;

            for (let py = stripY; py < piece.height; py += 2) {
                for (let px = stripY; px < piece.width; px += 2) {
                    const pieceValue = piece.data[py * piece.width + px];
                    const bgValue = background.data[(y + py) * background.width + x + px];
                    pieceMean += pieceValue;
                    bgMean += bgValue;
                    count++;
                }
            }

            pieceMean /= count;
            bgMean /= count;
            let covariance = 0;
            let pieceVariance = 0;
            let bgVariance = 0;

            for (let py = stripY; py < piece.height; py += 2) {
                for (let px = stripY; px < piece.width; px += 2) {
                    const pieceDelta = piece.data[py * piece.width + px] - pieceMean;
                    const bgDelta = background.data[(y + py) * background.width + x + px] - bgMean;
                    covariance += pieceDelta * bgDelta;
                    pieceVariance += pieceDelta * pieceDelta;
                    bgVariance += bgDelta * bgDelta;
                }
            }

            const score = covariance / Math.sqrt(pieceVariance * bgVariance + 1e-12);
            if (score > bestScore) {
                bestScore = score;
                bestX = x;
            }
        }
    }

    return { x: bestX, score: bestScore };
}

async function solveSliderCaptcha(config, origin, src, cookies, attempts = 0) {
    if (!config.cstCaptcha || !config.cstApi) return null;

    const createUrl = new URL(config.cstApi, origin);
    createUrl.searchParams.set('action', 'create');
    createUrl.searchParams.set('type', 'slide');

    const createResponse = await fetch(createUrl, {
        headers: {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Referer': src,
            'Cookie': cookies.header()
        }
    });
    cookies.update(createResponse);
    if (!createResponse.ok) throw new Error(`CAPTCHA create failed: ${createResponse.status}`);

    const createBody = await createResponse.text();
    let challenge;
    try {
        challenge = JSON.parse(createBody);
    } catch {
        challenge = null;
    }
    if (!challenge.id || !challenge.bg || !challenge.piece) {
        throw new Error(`Invalid slider CAPTCHA challenge: ${createBody}`);
    }

    const bgUrl = new URL(challenge.bg, origin);
    const pieceUrl = new URL(challenge.piece, origin);
    const background = await loadImagePixels(bgUrl, cookies, src);
    const pieceFull = await loadImagePixels(pieceUrl, cookies, src);
    const crop = 3;

    const piece = {
        width: pieceFull.width - crop * 2,
        height: pieceFull.height - crop * 2,
        data: new Uint8Array((pieceFull.width - crop * 2) * (pieceFull.height - crop * 2))
    };
    for (let y = 0; y < piece.height; y++) {
        for (let x = 0; x < piece.width; x++) {
            piece.data[y * piece.width + x] = pieceFull.data[(y + crop) * pieceFull.width + x + crop];
        }
    }

    const match = matchTemplate(background, piece);
    const verifyUrl = new URL(config.cstApi, origin);
    verifyUrl.searchParams.set('action', 'verify');
    const solvedX = match.x + crop;

    for (let attempt = 0; attempt < 1; attempt++) {
        const waitBeforeVerify = attempts === 0
            ? 1200 + Math.floor(Math.random() * 700)
            : 1200 + Math.floor(Math.random() * 700);
        await new Promise((resolve) => setTimeout(resolve, waitBeforeVerify));
        const jitter = 0;
        const form = new URLSearchParams({
            id: challenge.id,
            x: String(solvedX + jitter),
            y: String(challenge.y ?? 0)
        });
        const verifyResponse = await fetch(verifyUrl, {
            method: 'POST',
            headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                'Referer': src,
                'Cookie': cookies.header(),
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: form
        });
        cookies.update(verifyResponse);
        const body = await verifyResponse.text();

        let result;
        try {
            result = JSON.parse(body);
        } catch {
            result = { raw: body };
        }
        console.log('CAPTCHA verify result:', JSON.stringify(result));

        if (!verifyResponse.ok && verifyResponse.status !== 200) {
            throw new Error(`CAPTCHA verify failed: ${verifyResponse.status} ${body}`);
        }

        const token = result.apiToken || result.token || result.api_token || result.captchaToken || result.ticket;
        if (result.success && token) {
            return { challenge, match, result, token };
        }
        if (result.error === 'too_fast' && attempts < 2) {
            const retrySeconds = Math.max(1, Number(result.retry_after) || 128);
            console.log(`CAPTCHA locked for ${retrySeconds}s; waiting before a fresh challenge`);
            await new Promise((resolve) =>
                setTimeout(resolve, (retrySeconds + 2) * 1000)
            );
            return solveSliderCaptcha(config, origin, src, cookies, attempts + 1);
        }
        if (result.retry_after) {
            await new Promise((resolve) => setTimeout(resolve, Number(result.retry_after) * 1000));
        }
    }

    throw new Error('CAPTCHA verification was not accepted');
}

async function decryptLiveStreamUrls(ciphertext, wasmUrl, keyMetadata) {
    const keyValues = [
        keyMetadata?.key,
        keyMetadata?.decryption_key,
        keyMetadata?.decryptionKey,
        keyMetadata?.vs?.key,
        keyMetadata?.vs?.decryption_key,
        keyMetadata?.vs?.decryptionKey,
        keyMetadata?.data?.key,
        keyMetadata?.data?.decryption_key,
        keyMetadata?.data?.decryptionKey
    ];

    for (const value of keyValues) {
        const key = decodeKeyCandidate(value);
        if (!key) continue;
        const decrypted = decryptStreamUrls(ciphertext, key);
        if (isValidDecryptedUrls(decrypted)) return decrypted;
    }

    if (!wasmUrl) throw new Error('WASM URL was missing from the stream API response');

    const wasmResponse = await fetch(wasmUrl);
    if (!wasmResponse.ok) throw new Error(`WASM request failed: ${wasmResponse.status}`);
    const wasmBytes = new Uint8Array(await wasmResponse.arrayBuffer());
    const blocks = readWasmDataBlocks(wasmBytes);

    try {
        const keyOffsets = findChaChaKeyOffsets(wasmBytes);
        const firstBlock = blocks.find((block) => block.offset === keyOffsets.first);
        const secondBlock = blocks.find((block) => block.offset === keyOffsets.second);
        if (firstBlock && secondBlock) {
            const key = xorKeys(firstBlock.bytes, secondBlock.bytes);
            const decrypted = decryptStreamUrls(ciphertext, key);
            if (isValidDecryptedUrls(decrypted)) return decrypted;
        }
    } catch {
        // Try section and offset heuristics below.
    }

    for (const block of blocks) {
        const direct = decryptStreamUrls(ciphertext, block.bytes);
        if (isValidDecryptedUrls(direct)) return direct;
    }

    const zeroBlock = blocks.find((block) => block.offset === 0);
    for (const pairOffset of [512, 768, 2944, 3456, 3584, 3840]) {
        const secondBlock = blocks.find((block) => block.offset === pairOffset);
        if (!zeroBlock || !secondBlock) continue;
        const key = xorKeys(zeroBlock.bytes, secondBlock.bytes);
        const decrypted = decryptStreamUrls(ciphertext, key);
        if (isValidDecryptedUrls(decrypted)) return decrypted;
    }

    for (const first of blocks) {
        for (const second of blocks) {
            if (first.bytes === second.bytes) continue;
            const key = xorKeys(first.bytes, second.bytes);
            const decrypted = decryptStreamUrls(ciphertext, key);
            if (isValidDecryptedUrls(decrypted)) return decrypted;
        }
    }

    throw new Error(`Could not derive a valid key from ${blocks.length} WASM data blocks`);
}

async function debugCompare() {
    const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
    const srcResp = await fetch('https://vidsrc.sh/vs_src.php?type=movie&id=tt1300854', { headers: { 'User-Agent': UA, 'Referer': 'https://vidsrc.sh/' } });
    if (!srcResp.ok) throw new Error(`Source request failed: ${srcResp.status}`);
    const { src } = await srcResp.json();
    if (!src) throw new Error('Source URL was missing from the API response');

    const landResp = await fetch(src, { headers: { 'User-Agent': UA, 'Referer': 'https://vidsrc.sh/' } });
    if (!landResp.ok) throw new Error(`Landing page request failed: ${landResp.status}`);
    const landHtml = await landResp.text();
    const cfgMatch = landHtml.match(/window\.CFG\s*=\s*(\{[\s\S]*?\});/);
    if (!cfgMatch) throw new Error('Could not find window.CFG');
    const cfg = JSON.parse(cfgMatch[1]);
    const origin = new URL(src).origin;

    const playerResp = await fetch(origin + cfg.playerUrl, { headers: { 'User-Agent': UA, 'Referer': src } });
    if (!playerResp.ok) throw new Error(`Player request failed: ${playerResp.status}`);
    const playerHtml = await playerResp.text();
    const configMatch = playerHtml.match(/window\.CONFIG\s*=\s*(\{.*?\});/s);
    if (!configMatch) throw new Error('Could not find window.CONFIG');
    const config = JSON.parse(configMatch[1]);

    const cookies = new CookieJar();
    let captchaToken = null;
    if (!config.apiToken) {
        const captcha = await solveSliderCaptcha(config, origin, src, cookies);
        captchaToken = captcha?.token || null;
        if (captchaToken) config.apiToken = captchaToken;
    }
    if (!config.apiToken) throw new Error(`API token was missing after CAPTCHA solve: ${captchaToken}`);

    const streamApiUrl = 'https://data.vidsrc.sh/api.php?type=movie&imdb=tt1300854&stream_urls&api_token=' + encodeURIComponent(config.apiToken);
    const streamResp = await fetch(streamApiUrl, { headers: { 'User-Agent': UA, 'Referer': origin + '/' } });
    const json = await streamResp.json();
    if (!streamResp.ok) throw new Error(`Stream API request failed: ${streamResp.status} ${json.error || ''}`.trim());
    if (!json.data?.stream_urls) throw new Error('Encrypted stream URLs were missing from the API response');

    const enc = Buffer.from(json.data.stream_urls, 'base64');
    const decrypted = await decryptLiveStreamUrls(enc, json.vs?.wasm_url, json);
    console.log('Decrypted URL:\n', new TextDecoder().decode(decrypted));
}
debugCompare().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
});