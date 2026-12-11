import { xorKeys, decryptStreamUrls, isValidDecryptedUrls, decodeKeyCandidate } from '../crypto/chacha20.js';
import { findChaChaKeyOffsets } from './scan.js';
import { readWasmDataBlocks } from './data-section.js';

export async function decryptLiveStreamUrls(ciphertext, wasmUrl, keyMetadata) {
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
        // Fall back to heuristics if bytecode scanning fails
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

    for (let i = 0; i < blocks.length; i++) {
        for (let j = i + 1; j < blocks.length; j++) {
            const key = xorKeys(blocks[i].bytes, blocks[j].bytes);
            const decrypted = decryptStreamUrls(ciphertext, key);
            if (isValidDecryptedUrls(decrypted)) return decrypted;
        }
    }

    throw new Error(`Could not derive a valid key from ${blocks.length} WASM data blocks`);
}
