import { readUnsignedLEB128 } from './leb128.js';

export function readWasmDataBlocks(wasmBytes) {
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
