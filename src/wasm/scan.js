import { readSignedLEB128, readLEB128 } from './leb128.js';

export function findChaChaKeyOffsets(wasmBytes) {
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
