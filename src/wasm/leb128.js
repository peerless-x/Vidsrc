export function readUnsignedLEB128(bytes, state) {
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

export function readSignedLEB128(bytes, offset) {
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

export function readLEB128(bytes, offset) {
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
